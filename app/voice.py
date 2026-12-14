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
    """Per-IP sliding-window limit on billed ElevenLabs calls (voice sessions, TTS clips)."""

    def __init__(self, env_name: str, default: int) -> None:
        self._env_name = env_name
        self._default = default
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, ip: str) -> bool:
        limit = _int_env(self._env_name, self._default, 1, 500)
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


token_limiter = VoiceTokenLimiter("VOICE_TOKENS_PER_10_MIN", 6)
tts_limiter = VoiceTokenLimiter("TTS_PER_10_MIN", 30)
session_counter = SessionCounter()


# ---------------------------------------------------------------------------
# Text-to-speech for typed chat replies
# ---------------------------------------------------------------------------
# /api/tts only speaks text that /api/chat itself produced: every chat reply carries an HMAC over
# (timestamp, text) and /api/tts refuses anything unsigned, edited or older than TTS_SIG_MAX_AGE.
# Without this, the endpoint would be a free text-to-speech service on our ElevenLabs credits.
TTS_SIG_MAX_AGE = 900
TTS_MODEL = "eleven_flash_v2_5"
DEFAULT_VOICE_ID = "cjVigY5qzO86Huf0OWal"  # premade voice, same as the Speech Engine
_SIGNING_SECRET = os.getenv("VOICE_SIGNING_SECRET", "").encode() or os.urandom(32)


def _sig(ts: str, text: str) -> str:
    import hashlib
    import hmac

    return hmac.new(_SIGNING_SECRET, f"{ts}\n{text}".encode("utf-8"), hashlib.sha256).hexdigest()


def sign_reply(text: str) -> str:
    ts = str(int(time.time()))
    return f"{ts}.{_sig(ts, text)}"


def verify_reply(text: str, token: str) -> bool:
    import hmac

    ts, _, sig = (token or "").partition(".")
    if not ts.isdigit() or not sig:
        return False
    if abs(time.time() - int(ts)) > TTS_SIG_MAX_AGE:
        return False
    return hmac.compare_digest(sig, _sig(ts, text))


async def synthesize(text: str) -> bytes:
    from elevenlabs import AsyncElevenLabs

    client = AsyncElevenLabs(api_key=_api_key())
    chunks = []
    async for chunk in client.text_to_speech.convert(
        voice_id=os.getenv("ELEVENLABS_VOICE_ID", DEFAULT_VOICE_ID),
        text=speakable(text),
        model_id=TTS_MODEL,
        language_code="en",
        output_format="mp3_44100_64",
    ):
        chunks.append(chunk)
    return b"".join(chunks)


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


FILLERS = ("One moment, let me check that for you. ", "Still working on it. ", "Almost there. ")
FILLER_EVERY_SECONDS = float(os.getenv("VOICE_FILLER_EVERY_SECONDS", "5"))
TIMEOUT_SENTENCE = "Sorry, that is taking longer than expected. Please ask me again in a moment."


def _norm(text: str) -> str:
    return re.sub(r"[^\w]+", " ", text.lower()).strip()


def continues(previous: str, current: str) -> bool:
    """True if `current` is the same user turn as `previous`, possibly with more words added."""
    prev, cur = _norm(previous), _norm(current)
    return bool(prev) and cur.startswith(prev)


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
    # The assistant takes several seconds. Any speech or noise meanwhile arrives as a new transcript,
    # and the SDK cancels the handler for the previous one. So the answer runs in its own task that
    # survives that cancellation; a follow-up transcript that only extends the same question
    # ("...my portfolio? Are you there?") reuses it instead of starting over.
    pending: dict[str, Any] = {"task": None, "question": "", "started": 0.0, "filler_said": False}

    try:
        await ws.accept()
        session = SpeechEngineSession(ws, debug=os.getenv("VOICE_DEBUG", "false").lower() == "true")

        def answer_task(history: list[dict[str, str]]) -> asyncio.Task:
            async def run() -> Any:
                # Same context, guards and firewall as /api/chat. Context comes from server config only.
                ctx = resolve_public_client_context()
                result = await asyncio.to_thread(run_public_assistant, history, ctx)
                _audit("/ws/voice", client_ip, 200, tools=[tc["name"] for tc in result.tool_calls],
                       blocked=result.blocked_events, session_id=session.conversation_id or "")
                return result
            return asyncio.ensure_future(run())

        async def on_transcript(transcript: list[Any]) -> None:
            nonlocal turns
            history = transcript_to_history(transcript)
            question = next((m["content"] for m in reversed(history) if m["role"] == "user"), "").strip()
            if not question:
                return
            task = pending["task"]
            if task is None or not continues(pending["question"], question) or time.monotonic() - pending["started"] > 60:
                turns += 1  # only new assistant runs count (they are what costs)
                if turns > max_turns:
                    _audit("/ws/voice", client_ip, 429, blocked=["voice_turn_limit"],
                           session_id=session.conversation_id or "")
                    await session.send_response("This conversation has reached its limit. Thank you!")
                    session.close()
                    return
                task = answer_task(history)
                pending.update(task=task, question=question, started=time.monotonic(), filler_said=False)

            async def reply() -> Any:
                # ElevenLabs ends the whole call ("LLM response took too long") if a turn stays silent
                # too long, and the model gateway sometimes needs 15s+. So we keep speaking short,
                # complete sentences while waiting and give up gracefully at a deadline. The answer keeps
                # being computed: asking again reuses it instead of starting over.
                deadline = time.monotonic() + _int_env("VOICE_ANSWER_DEADLINE_SECONDS", 14, 1, 25)
                waits = iter(FILLERS)
                if not task.done() and not pending["filler_said"]:
                    pending["filler_said"] = True
                    yield next(waits)
                while not task.done():
                    left = deadline - time.monotonic()
                    if left <= 0:
                        yield TIMEOUT_SENTENCE
                        return
                    await asyncio.wait({task}, timeout=min(FILLER_EVERY_SECONDS, left))
                    if not task.done() and deadline - time.monotonic() > 2:
                        nxt = next(waits, None)
                        if nxt:
                            yield nxt
                result = task.result()
                if pending["task"] is task:
                    pending["task"] = None
                yield speakable(result.text)

            await session.send_response(reply())

        async def on_error(err: Exception) -> None:
            logger.warning("voice session error: %s", type(err).__name__)

        session.on("user_transcript", on_transcript)
        session.on("error", on_error)
        await session.run()
    finally:
        session_counter.release()
