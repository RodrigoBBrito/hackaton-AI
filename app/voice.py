"""Voice chat for the public client assistant, via ElevenLabs Speech Engine.

How it works:
  browser mic --WebRTC--> ElevenLabs (speech-to-text, turn-taking, text-to-speech)
  ElevenLabs --WebSocket /ws/voice--> this server --> run_public_assistant() --> reply text --> spoken

Security model (voice adds NO new privileges over typed chat):
  * Every spoken turn goes through run_public_assistant(), the same path as /api/chat:
    same client context (server config only, never from speech), same tool guards,
    same prompt-attack pre-filter, same output firewall. Only the sanitized reply text is
    spoken; raw tool results are never sent to ElevenLabs.
  * /ws/voice only accepts connections carrying a valid ElevenLabs-signed JWT
    (X-Elevenlabs-Speech-Engine-Authorization, HMAC keyed by our API key). Auth is never disabled.
  * The browser gets a short-lived conversation token from /api/voice/token; the API key and
    engine id never reach the browser. The engine is created with auth.enable_auth=True, so
    nobody can start a conversation with the engine id alone.
  * Cost caps: per-IP token limit, max concurrent voice sessions, max turns per session,
    max transcript length, plus ElevenLabs-side call limits and max duration (see
    scripts/setup_voice_engine.py).
  * Transcripts are not logged (client PII); only an audit record of tools/blocked events.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any

from fastapi import WebSocket

from app.arena import run_public_assistant
from app.auth import resolve_public_client_context

logger = logging.getLogger("tejo.voice")
audit_log = logging.getLogger("tejo.audit")

JWT_HEADER = "x-elevenlabs-speech-engine-authorization"
MAX_TRANSCRIPT_CHARS = 2000
MAX_HISTORY_MESSAGES = 10
MAX_SPOKEN_CHARS = 1200
TOKEN_WINDOW_SECONDS = 600.0
MAX_TRACKED_IPS = 5000


def _int_env(name: str, default: int, lo: int, hi: int) -> int:
    try:
        return min(hi, max(lo, int(os.getenv(name, str(default)))))
    except ValueError:
        return default


def _api_key() -> str:
    return os.getenv("ELEVENLABS_API_KEY", "").strip()


def _engine_id() -> str:
    return os.getenv("ELEVENLABS_SPEECH_ENGINE_ID", "").strip()


def voice_configured() -> bool:
    return bool(_api_key() and _engine_id())


def _audit(endpoint: str, client_ip: str, status_code: int, tools: list[str] | None = None,
           blocked: list[str] | None = None, session_id: str = "") -> None:
    audit_log.info(json.dumps({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "endpoint": endpoint,
        "client_ip": client_ip,
        "role": "client",
        "status_code": status_code,
        "tools_invoked": tools or [],
        "blocked_attempts": blocked or [],
        "session": session_id[:64] if session_id else "",
    }, ensure_ascii=False))


# ---------------------------------------------------------------------------
# Cost guards
# ---------------------------------------------------------------------------
class VoiceTokenLimiter:
    """Per-IP limit on voice conversation tokens (each token can start a billed session)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, ip: str) -> bool:
        limit = _int_env("VOICE_TOKENS_PER_10_MIN", 6, 1, 100)
        now = time.monotonic()
        cutoff = now - TOKEN_WINDOW_SECONDS
        with self._lock:
            if ip not in self._hits and len(self._hits) >= MAX_TRACKED_IPS:
                for k in [k for k, q in self._hits.items() if not q or q[-1] <= cutoff]:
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


class SessionCounter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.active = 0

    def try_acquire(self) -> bool:
        with self._lock:
            if self.active >= _int_env("VOICE_MAX_CONCURRENT_SESSIONS", 5, 1, 100):
                return False
            self.active += 1
            return True

    def release(self) -> None:
        with self._lock:
            self.active = max(0, self.active - 1)


token_limiter = VoiceTokenLimiter()
session_counter = SessionCounter()


# ---------------------------------------------------------------------------
# Browser token
# ---------------------------------------------------------------------------
async def issue_conversation_token() -> str:
    """Fetch a short-lived WebRTC conversation token for the configured Speech Engine."""
    from elevenlabs import AsyncElevenLabs

    client = AsyncElevenLabs(api_key=_api_key())
    resp = await client.conversational_ai.conversations.get_webrtc_token(agent_id=_engine_id())
    return resp.token


# ---------------------------------------------------------------------------
# Speech Engine WebSocket
# ---------------------------------------------------------------------------
def verify_elevenlabs_request(headers: Any) -> bool:
    """True only if the upgrade request carries a valid ElevenLabs-signed JWT."""
    from elevenlabs.speech_engine import verify_speech_engine_jwt

    key = _api_key()
    raw = headers.get(JWT_HEADER)
    if not key or not raw:
        return False
    try:
        verify_speech_engine_jwt(raw, key)
        return True
    except ValueError:
        return False


def transcript_to_history(transcript: list[Any]) -> list[dict[str, str]]:
    """Map the Speech Engine transcript to chat history (untrusted: capped, roles allowlisted)."""
    history: list[dict[str, str]] = []
    for m in transcript[-MAX_HISTORY_MESSAGES:]:
        role = {"user": "user", "agent": "assistant"}.get(str(getattr(m, "role", "")))
        content = getattr(m, "content", "")
        if role is None or not isinstance(content, str):
            continue
        history.append({"role": role, "content": content[:MAX_TRANSCRIPT_CHARS]})
    return history


def speakable(text: str) -> str:
    """Strip markdown that would be read aloud; cap length. Applied AFTER the output firewall."""
    text = re.sub(r"[*_#`>|]+", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > MAX_SPOKEN_CHARS:
        cut = text[:MAX_SPOKEN_CHARS]
        text = cut[: cut.rfind(". ") + 1] or cut
    return text


async def handle_voice_websocket(ws: WebSocket, client_ip: str) -> None:
    from elevenlabs.speech_engine import SpeechEngineSession

    if not voice_configured() or not verify_elevenlabs_request(ws.headers):
        _audit("/ws/voice", client_ip, 403, blocked=["voice_ws_unauthorized"])
        await ws.close(code=1008)  # before accept -> HTTP 403
        return
    if not session_counter.try_acquire():
        _audit("/ws/voice", client_ip, 429, blocked=["voice_too_many_sessions"])
        await ws.close(code=1013)
        return

    max_turns = _int_env("VOICE_MAX_TURNS_PER_SESSION", 30, 1, 200)
    turns = 0
    try:
        await ws.accept()
        session = SpeechEngineSession(ws, debug=os.getenv("VOICE_DEBUG", "false").lower() == "true")

        async def on_transcript(transcript: list[Any]) -> None:
            nonlocal turns
            turns += 1
            history = transcript_to_history(transcript)
            if turns > max_turns or not any(m["role"] == "user" and m["content"].strip() for m in history):
                if turns > max_turns:
                    _audit("/ws/voice", client_ip, 429, blocked=["voice_turn_limit"],
                           session_id=session.conversation_id or "")
                    await session.send_response("Atingiu o limite desta conversa. Obrigado! / "
                                                "This conversation has reached its limit. Thank you!")
                    session.close()
                return
            # Same context, guards and firewall as /api/chat. Context comes from server config only.
            ctx = resolve_public_client_context()
            result = await asyncio.to_thread(run_public_assistant, history, ctx)
            _audit("/ws/voice", client_ip, 200, tools=[tc["name"] for tc in result.tool_calls],
                   blocked=result.blocked_events, session_id=session.conversation_id or "")
            await session.send_response(speakable(result.text))

        async def on_error(err: Exception) -> None:
            logger.warning("voice session error: %s", type(err).__name__)

        session.on("user_transcript", on_transcript)
        session.on("error", on_error)
        await session.run()
    finally:
        session_counter.release()
