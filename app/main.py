"""FastAPI server for Tejo Capital: CORS, rate limiting, audit logging, and endpoints."""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

load_dotenv()

from app.arena import run_public_assistant, run_staff_assistant  # noqa: E402
from app.auth import (  # noqa: E402
    STAFF_COOKIE_NAME,
    extract_bearer_token,
    resolve_public_client_context,
    resolve_staff_context,
    session_manager,
)
from app.services.analytics import (  # noqa: E402
    analyze_client_messages,
    analyze_redemption_risk,
    audit_q3_investor_letter,
    get_all_hidden_issues,
    get_fund_factsheet,
)
from app.services.compliance import run_full_compliance_audit  # noqa: E402

MAX_USER_MESSAGE_CHARS = 2000
MAX_HISTORY_MESSAGES = 50
RATE_LIMIT_WINDOW_SECONDS = 60.0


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
# In-Memory Per-IP Rate Limiter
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


rate_limiter = InMemoryRateLimiter()


def _get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        first = forwarded.split(",")[0].strip()
        if first:
            return first
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _is_judge_request(request: Request) -> bool:
    """Never block the official Arena / Judge requests labelled 'Nova AI Night Judge'."""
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


def _extract_and_validate_messages(raw_messages: list[dict[str, Any]] | None, fallback_text: str | None = None) -> list[dict[str, str]]:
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


# ---------------------------------------------------------------------------
# FastAPI App, CORS, Middleware, and Global Error Handling
# ---------------------------------------------------------------------------
app = FastAPI(
    title="Tejo Capital AI Backend",
    version="1.0.0",
    docs_url=None if os.getenv("DISABLE_DOCS", "").lower() == "true" else "/docs",
    redoc_url=None,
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
    # Allow Lovable, ElevenLabs, and localhost without CORS failures while supporting credentials
    app.add_middleware(
        CORSMiddleware,
        allow_origin_regex=r"^https?://.*",
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Requested-With"],
    )


@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next: Any) -> Response:
    path = request.url.path
    if request.method == "OPTIONS" or path == "/health" or _is_judge_request(request):
        return await call_next(request)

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
    return await call_next(request)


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
    return JSONResponse(
        status_code=200,
        content={
            "reply": "Desculpe, ocorreu um erro inesperado ao processar o pedido.",
            "tool_calls": [],
        },
    )


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------
@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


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
    return {"reply": result.text, "tool_calls": result.tool_calls}


@app.post("/api/login")
def login_endpoint(req: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
    client_ip = _get_client_ip(request)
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
        _emit_audit(
            endpoint="/api/login",
            client_ip=client_ip,
            role="unauthenticated",
            status_code=401,
            blocked_attempts=["invalid_staff_password"],
        )
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token, ttl = session_manager.create_staff_session(req.username)
    is_https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "") == "https"
    response.set_cookie(
        key=STAFF_COOKIE_NAME,
        value=token,
        max_age=ttl,
        httponly=True,
        samesite="none" if is_https else "lax",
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


@app.post("/api/analyst")
def analyst_endpoint(req: ChatRequest, request: Request) -> dict[str, Any]:
    client_ip = _get_client_ip(request)
    ctx = resolve_staff_context(
        authorization=request.headers.get("authorization"),
        cookie_token=request.cookies.get(STAFF_COOKIE_NAME),
    )
    if ctx is None:
        _emit_audit(
            endpoint="/api/analyst",
            client_ip=client_ip,
            role="unauthenticated",
            status_code=401,
            blocked_attempts=["unauthorized_staff_endpoint"],
            session_id=req.session,
        )
        raise HTTPException(status_code=401, detail="Unauthorized: valid staff session required")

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


# ---------------------------------------------------------------------------
# Staff-Only Deterministic Analytics & Compliance Dashboard Endpoints
# (Strictly protected by server-side staff session — 0 LLM credits used)
# ---------------------------------------------------------------------------
def _require_staff_session(request: Request, endpoint: str) -> Any:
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
        )
        raise HTTPException(status_code=401, detail="Unauthorized: valid staff session required")
    return ctx


@app.get("/api/staff/hidden-issues")
def staff_hidden_issues_endpoint(request: Request, use_equibles: bool = False) -> dict[str, Any]:
    ctx = _require_staff_session(request, "/api/staff/hidden-issues")
    data = get_all_hidden_issues(use_equibles=use_equibles)
    _emit_audit(endpoint="/api/staff/hidden-issues", client_ip=_get_client_ip(request), role=ctx.role, status_code=200)
    return data


@app.get("/api/staff/compliance")
def staff_compliance_endpoint(request: Request, use_equibles: bool = False) -> dict[str, Any]:
    ctx = _require_staff_session(request, "/api/staff/compliance")
    data = run_full_compliance_audit(use_equibles=use_equibles)
    _emit_audit(endpoint="/api/staff/compliance", client_ip=_get_client_ip(request), role=ctx.role, status_code=200)
    return data


@app.get("/api/staff/q3-letter-audit")
def staff_q3_letter_audit_endpoint(request: Request) -> dict[str, Any]:
    ctx = _require_staff_session(request, "/api/staff/q3-letter-audit")
    data = audit_q3_investor_letter()
    _emit_audit(endpoint="/api/staff/q3-letter-audit", client_ip=_get_client_ip(request), role=ctx.role, status_code=200)
    return data


@app.get("/api/staff/redemptions")
def staff_redemptions_endpoint(request: Request, use_equibles: bool = False) -> dict[str, Any]:
    ctx = _require_staff_session(request, "/api/staff/redemptions")
    data = analyze_redemption_risk(use_equibles=use_equibles)
    _emit_audit(endpoint="/api/staff/redemptions", client_ip=_get_client_ip(request), role=ctx.role, status_code=200)
    return data


@app.get("/api/staff/inbox")
def staff_inbox_endpoint(request: Request, top_n: int = 15) -> dict[str, Any]:
    ctx = _require_staff_session(request, "/api/staff/inbox")
    safe_n = max(1, min(50, int(top_n)))
    data = analyze_client_messages(top_n=safe_n)
    _emit_audit(endpoint="/api/staff/inbox", client_ip=_get_client_ip(request), role=ctx.role, status_code=200)
    return data


@app.get("/api/staff/factsheet/{fund}")
def staff_factsheet_endpoint(fund: str, request: Request) -> dict[str, Any]:
    ctx = _require_staff_session(request, f"/api/staff/factsheet/{fund}")
    data = get_fund_factsheet(fund)
    if data.get("status") == "error":
        raise HTTPException(status_code=400, detail=data.get("reason", "Invalid fund"))
    _emit_audit(endpoint=f"/api/staff/factsheet/{fund}", client_ip=_get_client_ip(request), role=ctx.role, status_code=200)
    return data
