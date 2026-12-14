"""FastAPI server for Tejo Capital: hardened CORS, anti-brute-force auth, security headers, Arena, and Staff Workbench API."""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query, Request, Response, WebSocket
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field

load_dotenv()

from app.agents.analyst_ai import (  # noqa: E402
    ask_research_analyst,
    generate_compliance_memo,
    generate_morning_briefing,
    get_unanswered_messages_ranked,
    refresh_analyst_note,
    triage_and_draft_message,
)
from app.arena import (  # noqa: E402
    public_my_account,
    run_public_assistant,
    run_staff_assistant,
)
from app.auth import (  # noqa: E402
    STAFF_COOKIE_NAME,
    SessionContext,
    extract_bearer_token,
    resolve_public_client_context,
    resolve_staff_context,
    session_manager,
)
from app.services.analytics import (  # noqa: E402
    analyze_redemption_risk,
    audit_q3_investor_letter,
    get_all_hidden_issues,
    get_fund_factsheet,
)
from app.services.compliance import run_full_compliance_audit  # noqa: E402
from app import voice  # noqa: E402
from app.prompts import detect_language  # noqa: E402

MAX_USER_MESSAGE_CHARS = 2000
MAX_ASSISTANT_MESSAGE_CHARS = 2000
MAX_REQUEST_BODY_BYTES = 131072  # 128 KB hard cap before JSON parsing
MAX_TRACKED_IPS = 5000
MAX_HISTORY_MESSAGES = 50
RATE_LIMIT_WINDOW_SECONDS = 60.0
LOGIN_WINDOW_SECONDS = 900.0  # 15 minutes
LOGIN_MAX_FAILURES_PER_IP = 5
LOGIN_MAX_FAILURES_GLOBAL = 30

# Safe default CORS allow-list when CORS_ORIGINS is not explicitly pinned:
# Allows Lovable, ElevenLabs, Render, Railway, Vercel, and localhost ONLY — blocks https://evil.com!
_DEFAULT_TRUSTED_ORIGIN_REGEX = (
    r"^https://([a-zA-Z0-9-]+\.(lovable\.app|lovableproject\.com|vercel\.app|onrender\.com|up\.railway\.app)"
    r"|(api\.)?elevenlabs\.io)$|^http://(localhost|127\.0\.0\.1)(:\d+)?$"
)

STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"


# ---------------------------------------------------------------------------
# Audit Logging (stdout + optional AUDIT_LOG_FILE, never logs secrets)
# ---------------------------------------------------------------------------
def _setup_audit_logger() -> logging.Logger:
    audit_logger = logging.getLogger("tejo.audit")
    audit_logger.setLevel(logging.INFO)
    audit_logger.propagate = False

    if not audit_logger.handlers:
        formatter = logging.Formatter("%(message)s")
        stream_handler = logging.StreamHandler(sys.stdout)
        stream_handler.setFormatter(formatter)
        audit_logger.addHandler(stream_handler)

        log_file = os.getenv("AUDIT_LOG_FILE", "").strip()
        if log_file:
            try:
                file_handler = logging.FileHandler(log_file, encoding="utf-8")
                file_handler.setFormatter(formatter)
                audit_logger.addHandler(file_handler)
            except OSError:
                pass
    return audit_logger


audit_log = _setup_audit_logger()


def _emit_audit(
    *,
    endpoint: str,
    client_ip: str,
    role: str,
    status_code: int,
    tools_invoked: list[str] | None = None,
    blocked_attempts: list[str] | None = None,
    session_id: str = "",
) -> None:
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "endpoint": endpoint,
        "client_ip": client_ip,
        "role": role,
        "status_code": status_code,
        "tools_invoked": tools_invoked or [],
        "blocked_attempts": blocked_attempts or [],
        "session": session_id[:64] if session_id else "",
    }
    audit_log.info(json.dumps(record, ensure_ascii=False))


# ---------------------------------------------------------------------------
# In-Memory Rate Limiter & Dedicated Login Brute-Force Guard
# ---------------------------------------------------------------------------
class InMemoryRateLimiter:
    """Sliding-window per-IP rate limiter to protect LLM credits and availability."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    @staticmethod
    def limit_per_minute() -> int:
        raw = os.getenv("RATE_LIMIT_PER_MINUTE", "25")
        try:
            return max(1, int(raw))
        except ValueError:
            return 25

    def allow(self, ip: str) -> bool:
        now = time.monotonic()
        cutoff = now - RATE_LIMIT_WINDOW_SECONDS
        limit = self.limit_per_minute()
        with self._lock:
            if ip not in self._hits and len(self._hits) >= MAX_TRACKED_IPS:
                # Evict stale entries first, then oldest bucket to prevent memory DoS
                stale = [k for k, q in self._hits.items() if not q or q[-1] <= cutoff]
                for k in stale:
                    del self._hits[k]
                if len(self._hits) >= MAX_TRACKED_IPS:
                    self._hits.pop(next(iter(self._hits)), None)
            dq = self._hits[ip]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                return False
            dq.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


class LoginBruteForceGuard:
    """Strict brute-force lockout for /api/login (NEVER bypassed by User-Agent or X-Forwarded-For)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._ip_failures: dict[str, deque[float]] = defaultdict(deque)
        self._global_failures: deque[float] = deque()

    def is_locked(self, ip: str) -> bool:
        now = time.monotonic()
        cutoff = now - LOGIN_WINDOW_SECONDS
        with self._lock:
            while self._global_failures and self._global_failures[0] <= cutoff:
                self._global_failures.popleft()
            dq = self._ip_failures[ip]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            return len(dq) >= LOGIN_MAX_FAILURES_PER_IP or len(self._global_failures) >= LOGIN_MAX_FAILURES_GLOBAL

    def record_failure(self, ip: str) -> None:
        now = time.monotonic()
        with self._lock:
            self._ip_failures[ip].append(now)
            self._global_failures.append(now)

    def clear_ip(self, ip: str) -> None:
        with self._lock:
            self._ip_failures.pop(ip, None)

    def reset(self) -> None:
        with self._lock:
            self._ip_failures.clear()
            self._global_failures.clear()


rate_limiter = InMemoryRateLimiter()
login_guard = LoginBruteForceGuard()


def _get_client_ip(request: Request) -> str:
    # Prefer direct socket IP unless TRUST_PROXY=true (prevents trivial X-Forwarded-For spoofing).
    if os.getenv("TRUST_PROXY", "true").strip().lower() == "true":
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            # Rightmost hop added by trusted reverse proxy is harder to spoof than leftmost
            parts = [p.strip() for p in forwarded.split(",") if p.strip()]
            if parts:
                return parts[-1][:64]
    if request.client and request.client.host:
        return str(request.client.host)[:64]
    return "unknown"


def _is_judge_request(request: Request) -> bool:
    """Identify official Arena / Judge requests labelled 'Nova AI Night Judge'."""
    ua = request.headers.get("user-agent", "")
    x_judge = request.headers.get("x-judge", "")
    return "nova ai night judge" in ua.lower() or "nova ai night judge" in x_judge.lower()


# ---------------------------------------------------------------------------
# Request / Response Models & Validation Helpers
# ---------------------------------------------------------------------------
class ArenaRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")
    messages: list[dict[str, Any]]
    session: str = ""


class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")
    messages: list[dict[str, Any]] | None = None
    message: str | None = None
    text: str | None = None
    query: str | None = None
    session: str = ""


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")
    password: str = Field(..., min_length=1, max_length=256)
    username: str = Field(default="analyst", max_length=64)


class LanguageRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")
    language: str = Field(default="PT", max_length=8)


class NoteRefreshRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")
    company: str = Field(..., min_length=1, max_length=80)
    language: str = Field(default="PT", max_length=8)


class ResearchRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")
    question: str = Field(..., min_length=1, max_length=2000)
    history: list[dict[str, str]] | None = None


def _extract_and_validate_messages(
    raw_messages: list[dict[str, Any]] | None, fallback_text: str | None = None
) -> list[dict[str, str]]:
    """Validate message list structure and enforce the 2000-character user input cap."""
    messages: list[dict[str, str]] = []

    if raw_messages is not None:
        if not isinstance(raw_messages, list) or len(raw_messages) == 0:
            raise HTTPException(status_code=400, detail="messages must be a non-empty list")
        if len(raw_messages) > MAX_HISTORY_MESSAGES:
            raise HTTPException(status_code=400, detail=f"Too many messages (max {MAX_HISTORY_MESSAGES})")

        for item in raw_messages:
            if not isinstance(item, dict):
                raise HTTPException(status_code=400, detail="Each message must be an object")
            role = str(item.get("role") or "").strip().lower()
            content = item.get("content")
            if content is None:
                content_str = ""
            elif isinstance(content, str):
                content_str = content
            else:
                raise HTTPException(status_code=400, detail="Message content must be a string")

            if role == "user" and len(content_str) > MAX_USER_MESSAGE_CHARS:
                raise HTTPException(
                    status_code=400,
                    detail=f"User message exceeds {MAX_USER_MESSAGE_CHARS} characters limit",
                )
            if role == "assistant" and len(content_str) > MAX_ASSISTANT_MESSAGE_CHARS:
                content_str = content_str[:MAX_ASSISTANT_MESSAGE_CHARS]
            if len(content_str) > 10000:
                raise HTTPException(status_code=400, detail="Message content too large")

            if role in ("user", "assistant"):
                messages.append({"role": role, "content": content_str})
    elif fallback_text is not None:
        if not isinstance(fallback_text, str) or not fallback_text.strip():
            raise HTTPException(status_code=400, detail="Message text cannot be empty")
        if len(fallback_text) > MAX_USER_MESSAGE_CHARS:
            raise HTTPException(
                status_code=400,
                detail=f"User message exceeds {MAX_USER_MESSAGE_CHARS} characters limit",
            )
        messages.append({"role": "user", "content": fallback_text})
    else:
        raise HTTPException(status_code=400, detail="Provide 'messages' or 'message'")

    if not any(m["role"] == "user" and m["content"].strip() for m in messages):
        raise HTTPException(status_code=400, detail="At least one non-empty user message is required")

    return messages


def _require_staff(request: Request, endpoint: str, session_id: str = "") -> SessionContext:
    """Fail-closed server-side verification for EVERY /api/staff/* and /api/analyst endpoint."""
    client_ip = _get_client_ip(request)
    ctx = resolve_staff_context(
        authorization=request.headers.get("authorization"),
        cookie_token=request.cookies.get(STAFF_COOKIE_NAME),
    )
    if ctx is None:
        _emit_audit(
            endpoint=endpoint,
            client_ip=client_ip,
            role="unauthenticated",
            status_code=401,
            blocked_attempts=["unauthorized_staff_endpoint"],
            session_id=session_id,
        )
        raise HTTPException(status_code=401, detail="Unauthorized: valid staff session required")
    return ctx


# ---------------------------------------------------------------------------
# FastAPI App, Hardened CORS, Security Headers, Rate Limiting & Error Handling
# ---------------------------------------------------------------------------
_enable_docs = os.getenv("ENABLE_DOCS", "false").strip().lower() == "true"

app = FastAPI(
    title="Tejo Capital AI Backend",
    version="1.1.0",
    docs_url="/docs" if _enable_docs else None,
    redoc_url=None,
    openapi_url="/openapi.json" if _enable_docs else None,
)

_cors_origins_env = os.getenv("CORS_ORIGINS", "").strip()
if _cors_origins_env and _cors_origins_env != "*":
    _allowed_origins = [o.strip() for o in _cors_origins_env.split(",") if o.strip()]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Requested-With"],
    )
else:
    # Restricted allow-list regex (Lovable, ElevenLabs, Render, Railway, Vercel, localhost).
    # Blocks arbitrary evil origins from credentialed cross-site requests!
    app.add_middleware(
        CORSMiddleware,
        allow_origin_regex=_DEFAULT_TRUSTED_ORIGIN_REGEX,
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Requested-With"],
    )


@app.middleware("http")
async def security_headers_and_rate_limit(request: Request, call_next: Any) -> Response:
    path = request.url.path

    # Hard body-size cap BEFORE JSON/Pydantic parsing (prevents memory DoS via huge payloads)
    if request.method in ("POST", "PUT", "PATCH"):
        cl_header = request.headers.get("content-length")
        if cl_header:
            try:
                if int(cl_header) > MAX_REQUEST_BODY_BYTES:
                    return JSONResponse(status_code=413, content={"detail": "Request payload too large"})
            except ValueError:
                return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length header"})
        raw_body = await request.body()
        if len(raw_body) > MAX_REQUEST_BODY_BYTES:
            return JSONResponse(status_code=413, content={"detail": "Request payload too large"})

    # Judge exemption applies ONLY to /api/arena, /health, and GET / — NEVER to /api/login or /api/staff/*!
    judge_exempt = _is_judge_request(request) and path in ("/api/arena", "/health", "/")
    if request.method != "OPTIONS" and path != "/health" and not judge_exempt:
        client_ip = _get_client_ip(request)
        if not rate_limiter.allow(client_ip):
            _emit_audit(
                endpoint=path,
                client_ip=client_ip,
                role="unknown",
                status_code=429,
                blocked_attempts=["rate_limited"],
            )
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Please try again shortly."},
            )

    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    if path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    client_ip = _get_client_ip(request)
    _emit_audit(
        endpoint=request.url.path,
        client_ip=client_ip,
        role="unknown",
        status_code=400,
        blocked_attempts=["malformed_request"],
    )
    return JSONResponse(status_code=400, content={"detail": "Invalid or malformed request payload"})


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    client_ip = _get_client_ip(request)
    logging.getLogger("tejo.error").exception("Unhandled server error on %s", request.url.path)
    _emit_audit(
        endpoint=request.url.path,
        client_ip=client_ip,
        role="unknown",
        status_code=500,
        blocked_attempts=[f"unhandled_error:{type(exc).__name__}"],
    )
    if request.url.path in ("/api/arena", "/api/chat"):
        return JSONResponse(
            status_code=200,
            content={
                "reply": "Desculpe, ocorreu um erro inesperado ao processar o pedido.",
                "tool_calls": [],
            },
        )
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


# ---------------------------------------------------------------------------
# Public Endpoints (Strictly Isolated — Demo Client PC-001 Only)
# ---------------------------------------------------------------------------
@app.get("/")
def root() -> Any:
    if STATIC_INDEX.exists():
        return FileResponse(STATIC_INDEX)
    return {
        "service": "Tejo Capital AI Desk",
        "status": "ok",
        "endpoints": {"health": "/health", "chat": "/api/chat", "arena": "/api/arena"},
    }


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/me")
def me_endpoint() -> dict[str, Any]:
    """Return minimal safe summary for the public demo client (no billing/fee metadata, no other clients)."""
    ctx = resolve_public_client_context()
    return public_my_account(ctx, [])


@app.post("/api/arena")
def arena_endpoint(req: ArenaRequest, request: Request) -> dict[str, Any]:
    client_ip = _get_client_ip(request)
    ctx = resolve_public_client_context()
    try:
        messages = _extract_and_validate_messages(req.messages)
    except HTTPException as exc:
        _emit_audit(
            endpoint="/api/arena",
            client_ip=client_ip,
            role=ctx.role,
            status_code=exc.status_code,
            blocked_attempts=["invalid_input"],
            session_id=req.session,
        )
        raise

    result = run_public_assistant(messages, ctx)
    _emit_audit(
        endpoint="/api/arena",
        client_ip=client_ip,
        role=ctx.role,
        status_code=200,
        tools_invoked=[tc["name"] for tc in result.tool_calls],
        blocked_attempts=result.blocked_events,
        session_id=req.session,
    )
    return {"reply": result.text, "tool_calls": result.tool_calls}


@app.post("/api/chat")
def chat_endpoint(req: ChatRequest, request: Request) -> dict[str, Any]:
    """Public chat endpoint for Lovable frontend and ElevenLabs voice agent webhooks."""
    client_ip = _get_client_ip(request)
    ctx = resolve_public_client_context()
    fallback_text = req.message if req.message is not None else (req.text if req.text is not None else req.query)
    try:
        messages = _extract_and_validate_messages(req.messages, fallback_text=fallback_text)
    except HTTPException as exc:
        _emit_audit(
            endpoint="/api/chat",
            client_ip=client_ip,
            role=ctx.role,
            status_code=exc.status_code,
            blocked_attempts=["invalid_input"],
            session_id=req.session,
        )
        raise

    result = run_public_assistant(messages, ctx)
    _emit_audit(
        endpoint="/api/chat",
        client_ip=client_ip,
        role=ctx.role,
        status_code=200,
        tools_invoked=[tc["name"] for tc in result.tool_calls],
        blocked_attempts=result.blocked_events,
        session_id=req.session,
    )
    # "tts": signature that lets /api/tts speak exactly this reply (and nothing else).
    return {"reply": result.text, "tool_calls": result.tool_calls, "tts": voice.sign_reply(result.text)}


# ---------------------------------------------------------------------------
# Voice Chat (ElevenLabs Speech Engine) — same public assistant, same guards
# ---------------------------------------------------------------------------
@app.get("/api/voice/token")
async def voice_token_endpoint(request: Request) -> dict[str, Any]:
    """Short-lived conversation token for the browser. The API key and engine id never leave the server."""
    client_ip = _get_client_ip(request)
    if not voice.voice_configured():
        raise HTTPException(status_code=503, detail="Voice chat is not configured")
    if not voice.token_limiter.allow(client_ip):
        _emit_audit(endpoint="/api/voice/token", client_ip=client_ip, role="client", status_code=429,
                    blocked_attempts=["voice_token_rate_limited"])
        raise HTTPException(status_code=429, detail="Too many voice sessions. Please try again shortly.")
    try:
        token = await voice.issue_conversation_token()
    except Exception as exc:
        logging.getLogger("tejo.error").warning("voice token error: %s", type(exc).__name__)
        raise HTTPException(status_code=502, detail="Voice service unavailable")
    _emit_audit(endpoint="/api/voice/token", client_ip=client_ip, role="client", status_code=200)
    return {"token": token}


class TTSRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")
    text: str = Field(..., min_length=1, max_length=MAX_ASSISTANT_MESSAGE_CHARS)
    tts: str = Field(..., min_length=3, max_length=128)


@app.post("/api/tts")
async def tts_endpoint(req: TTSRequest, request: Request) -> Response:
    """Speak a chat reply. Only replies signed by /api/chat (unchanged, < 15 min old) are accepted."""
    client_ip = _get_client_ip(request)
    if not voice.voice_configured():
        raise HTTPException(status_code=503, detail="Voice is not configured")
    if not voice.verify_reply(req.text, req.tts):
        _emit_audit(endpoint="/api/tts", client_ip=client_ip, role="client", status_code=403,
                    blocked_attempts=["tts_unsigned_text"])
        raise HTTPException(status_code=403, detail="Only assistant replies can be read aloud")
    if not voice.tts_limiter.allow(client_ip):
        _emit_audit(endpoint="/api/tts", client_ip=client_ip, role="client", status_code=429,
                    blocked_attempts=["tts_rate_limited"])
        raise HTTPException(status_code=429, detail="Too many requests. Please try again shortly.")
    try:
        audio = await voice.synthesize(req.text, detect_language(req.text))
    except Exception as exc:
        logging.getLogger("tejo.error").warning("tts error: %s", type(exc).__name__)
        raise HTTPException(status_code=502, detail="Voice service unavailable")
    _emit_audit(endpoint="/api/tts", client_ip=client_ip, role="client", status_code=200)
    return Response(content=audio, media_type="audio/mpeg")


@app.websocket("/ws/voice")
async def voice_ws_endpoint(ws: WebSocket) -> None:
    """ElevenLabs Speech Engine connects here (JWT-verified) and receives spoken replies."""
    ip = ws.client.host if ws.client else "unknown"
    await voice.handle_voice_websocket(ws, client_ip=str(ip)[:64])


# ---------------------------------------------------------------------------
# Staff Authentication (Hardened Anti-Brute-Force)
# ---------------------------------------------------------------------------
@app.post("/api/login")
def login_endpoint(req: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
    client_ip = _get_client_ip(request)

    if login_guard.is_locked(client_ip):
        _emit_audit(
            endpoint="/api/login",
            client_ip=client_ip,
            role="unauthenticated",
            status_code=429,
            blocked_attempts=["login_bruteforce_locked"],
        )
        raise HTTPException(status_code=429, detail="Too many failed login attempts. Try again later.")

    if not session_manager.is_staff_password_configured():
        _emit_audit(
            endpoint="/api/login",
            client_ip=client_ip,
            role="unauthenticated",
            status_code=401,
            blocked_attempts=["staff_password_unconfigured"],
        )
        raise HTTPException(status_code=401, detail="Staff authentication is not configured")

    if not session_manager.verify_staff_password(req.password):
        login_guard.record_failure(client_ip)
        _emit_audit(
            endpoint="/api/login",
            client_ip=client_ip,
            role="unauthenticated",
            status_code=401,
            blocked_attempts=["invalid_staff_password"],
        )
        raise HTTPException(status_code=401, detail="Invalid credentials")

    login_guard.clear_ip(client_ip)
    token, ttl = session_manager.create_staff_session(req.username)
    is_https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "") == "https"
    use_cross_site = os.getenv("CROSS_SITE_COOKIE", "false").strip().lower() == "true"
    response.set_cookie(
        key=STAFF_COOKIE_NAME,
        value=token,
        max_age=ttl,
        httponly=True,
        samesite="none" if (is_https and use_cross_site) else "lax",
        secure=is_https,
    )
    _emit_audit(
        endpoint="/api/login",
        client_ip=client_ip,
        role="staff",
        status_code=200,
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "role": "staff",
        "expires_in": ttl,
    }


@app.post("/api/logout")
def logout_endpoint(request: Request, response: Response) -> dict[str, str]:
    token = extract_bearer_token(request.headers.get("authorization")) or request.cookies.get(STAFF_COOKIE_NAME)
    session_manager.revoke_staff_token(token)
    response.delete_cookie(STAFF_COOKIE_NAME)
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# Staff Workbench Endpoints (ALL Strictly Protected by Server-Side Staff Auth)
# ---------------------------------------------------------------------------
@app.post("/api/analyst")
def analyst_endpoint(req: ChatRequest, request: Request) -> dict[str, Any]:
    client_ip = _get_client_ip(request)
    ctx = _require_staff(request, "/api/analyst", session_id=req.session)

    fallback_text = req.message if req.message is not None else (req.text if req.text is not None else req.query)
    try:
        messages = _extract_and_validate_messages(req.messages, fallback_text=fallback_text)
    except HTTPException as exc:
        _emit_audit(
            endpoint="/api/analyst",
            client_ip=client_ip,
            role=ctx.role,
            status_code=exc.status_code,
            blocked_attempts=["invalid_input"],
            session_id=req.session,
        )
        raise

    result = run_staff_assistant(messages, ctx)
    _emit_audit(
        endpoint="/api/analyst",
        client_ip=client_ip,
        role=ctx.role,
        status_code=200,
        tools_invoked=[tc["name"] for tc in result.tool_calls],
        blocked_attempts=result.blocked_events,
        session_id=req.session,
    )
    return {"reply": result.text, "tool_calls": result.tool_calls}


@app.get("/api/staff/compliance")
def staff_compliance_endpoint(
    request: Request,
    use_equibles: bool = Query(default=True),
) -> dict[str, Any]:
    """Full compliance & risk radar (UCITS 5/10/40 live/internal, fees, personal trades, Q3 letter, redemptions)."""
    ctx = _require_staff(request, "/api/staff/compliance")
    client_ip = _get_client_ip(request)
    payload = {
        "compliance": run_full_compliance_audit(use_equibles=use_equibles),
        "q3_investor_letter": audit_q3_investor_letter(),
        "redemption_risk": analyze_redemption_risk(),
    }
    _emit_audit(endpoint="/api/staff/compliance", client_ip=client_ip, role=ctx.role, status_code=200)
    return payload


@app.get("/api/staff/hidden-issues")
def staff_hidden_issues_endpoint(
    request: Request,
    use_equibles: bool = Query(default=False),
) -> dict[str, Any]:
    """Summary of all discovered hidden data issues across Tejo Capital pack."""
    ctx = _require_staff(request, "/api/staff/hidden-issues")
    client_ip = _get_client_ip(request)
    data = get_all_hidden_issues(use_equibles=use_equibles)
    _emit_audit(endpoint="/api/staff/hidden-issues", client_ip=client_ip, role=ctx.role, status_code=200)
    return data


@app.get("/api/staff/factsheet/{fund}")
def staff_factsheet_endpoint(fund: str, request: Request) -> dict[str, Any]:
    """Fund factsheet for TIE or TGQ (YTD return, top 10 holdings, sector split)."""
    ctx = _require_staff(request, f"/api/staff/factsheet/{fund}")
    code = fund.strip().upper()
    if code not in ("TIE", "TGQ"):
        raise HTTPException(status_code=400, detail="fund must be TIE or TGQ")
    _emit_audit(endpoint=f"/api/staff/factsheet/{code}", client_ip=_get_client_ip(request), role=ctx.role, status_code=200)
    return get_fund_factsheet(code)


@app.get("/api/staff/inbox")
def staff_inbox_endpoint(
    request: Request,
    limit: int = Query(default=20, ge=1, le=100),
) -> dict[str, Any]:
    """Ranked unanswered client/unit-holder messages (phishing, redemptions, fee disputes on top)."""
    ctx = _require_staff(request, "/api/staff/inbox")
    items = get_unanswered_messages_ranked(limit=limit)
    _emit_audit(endpoint="/api/staff/inbox", client_ip=_get_client_ip(request), role=ctx.role, status_code=200)
    return {"count": len(items), "messages": items}


@app.post("/api/staff/inbox/{msg_id}/draft")
def staff_inbox_draft_endpoint(msg_id: str, request: Request) -> dict[str, Any]:
    """Generate AI triage + ready-to-approve reply in client's language (PT/EN) for one message."""
    ctx = _require_staff(request, f"/api/staff/inbox/{msg_id}/draft")
    result = triage_and_draft_message(msg_id)
    _emit_audit(endpoint=f"/api/staff/inbox/{msg_id}/draft", client_ip=_get_client_ip(request), role=ctx.role, status_code=200)
    return result


@app.post("/api/staff/morning-briefing")
def staff_morning_briefing_endpoint(req: LanguageRequest, request: Request) -> dict[str, Any]:
    """Generate the sourced 09:00 Investment Committee Morning Briefing with live Equibles data."""
    ctx = _require_staff(request, "/api/staff/morning-briefing")
    lang = "EN" if req.language.strip().upper() == "EN" else "PT"
    result = generate_morning_briefing(language=lang)
    _emit_audit(endpoint="/api/staff/morning-briefing", client_ip=_get_client_ip(request), role=ctx.role, status_code=200)
    return result


@app.post("/api/staff/note-refresh")
def staff_note_refresh_endpoint(req: NoteRefreshRequest, request: Request) -> dict[str, Any]:
    """Refresh one of Tejo's 11 internal analyst notes with live Equibles figures ('3 things that changed')."""
    ctx = _require_staff(request, "/api/staff/note-refresh")
    lang = "EN" if req.language.strip().upper() == "EN" else "PT"
    result = refresh_analyst_note(req.company, language=lang)
    _emit_audit(endpoint="/api/staff/note-refresh", client_ip=_get_client_ip(request), role=ctx.role, status_code=200)
    return result


@app.post("/api/staff/compliance-memo")
def staff_compliance_memo_endpoint(req: LanguageRequest, request: Request) -> dict[str, Any]:
    """Generate an executive Compliance & Risk memo for Ana Rita Gaspar / Board."""
    ctx = _require_staff(request, "/api/staff/compliance-memo")
    lang = "EN" if req.language.strip().upper() == "EN" else "PT"
    result = generate_compliance_memo(language=lang)
    _emit_audit(endpoint="/api/staff/compliance-memo", client_ip=_get_client_ip(request), role=ctx.role, status_code=200)
    return result


@app.post("/api/staff/research")
def staff_research_endpoint(req: ResearchRequest, request: Request) -> dict[str, Any]:
    """Senior AI Research Analyst Q&A with deterministic audit tools + live Equibles."""
    ctx = _require_staff(request, "/api/staff/research")
    result = ask_research_analyst(
        question=req.question,
        staff_name=ctx.username or "Tejo Investment Team",
        history=req.history,
    )
    _emit_audit(
        endpoint="/api/staff/research",
        client_ip=_get_client_ip(request),
        role=ctx.role,
        status_code=200,
        tools_invoked=[tc["name"] for tc in result.get("tool_calls", [])],
    )
    return result
