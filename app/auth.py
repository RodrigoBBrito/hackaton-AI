"""Session management, staff authentication, and strict client isolation."""

from __future__ import annotations

import hmac
import os
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Literal

STAFF_COOKIE_NAME = "tejo_staff_session"
_MAX_SESSIONS = 1000


@dataclass(frozen=True)
class SessionContext:
    """Immutable server-resolved execution context for a request."""

    role: Literal["client", "staff"]
    client_id: str
    staff_verified: bool = False
    username: str | None = None


class SessionManager:
    """In-memory server-side session store for authenticated staff users."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._staff_sessions: dict[str, dict[str, object]] = {}

    @staticmethod
    def _ttl_seconds() -> int:
        raw = os.getenv("STAFF_SESSION_TTL_SECONDS", "43200")
        try:
            return max(60, int(raw))
        except ValueError:
            return 43200

    @staticmethod
    def is_staff_password_configured() -> bool:
        return bool(os.getenv("STAFF_PASSWORD", ""))

    @staticmethod
    def verify_staff_password(password: str) -> bool:
        """Constant-time verification against STAFF_PASSWORD env var."""
        expected = os.getenv("STAFF_PASSWORD", "")
        if not expected or not isinstance(password, str) or not password:
            return False
        return hmac.compare_digest(password.encode("utf-8"), expected.encode("utf-8"))

    def _prune_expired_locked(self, now: float) -> None:
        expired = [tok for tok, meta in self._staff_sessions.items() if float(meta["expires_at"]) <= now]
        for tok in expired:
            del self._staff_sessions[tok]

    def create_staff_session(self, username: str = "analyst") -> tuple[str, int]:
        """Issue a cryptographically random bearer token stored only on the server."""
        now = time.time()
        ttl = self._ttl_seconds()
        token = secrets.token_urlsafe(32)
        clean_user = (username or "analyst").strip()[:64] or "analyst"

        with self._lock:
            self._prune_expired_locked(now)
            if len(self._staff_sessions) >= _MAX_SESSIONS:
                # Evict oldest session to bound memory usage
                oldest_tok = min(
                    self._staff_sessions,
                    key=lambda t: float(self._staff_sessions[t]["created_at"]),
                )
                del self._staff_sessions[oldest_tok]

            self._staff_sessions[token] = {
                "username": clean_user,
                "created_at": now,
                "expires_at": now + ttl,
            }
        return token, ttl

    def verify_staff_token(self, token: str | None) -> SessionContext | None:
        """Validate a staff bearer/cookie token and return a staff SessionContext."""
        if not token or not isinstance(token, str):
            return None
        clean = token.strip()
        if not clean:
            return None

        now = time.time()
        with self._lock:
            meta = self._staff_sessions.get(clean)
            if not meta:
                return None
            if float(meta["expires_at"]) <= now:
                del self._staff_sessions[clean]
                return None
            username = str(meta.get("username") or "analyst")

        return SessionContext(
            role="staff",
            client_id="STAFF",
            staff_verified=True,
            username=username,
        )

    def revoke_staff_token(self, token: str | None) -> bool:
        if not token:
            return False
        with self._lock:
            return self._staff_sessions.pop(token.strip(), None) is not None

    def clear_all(self) -> None:
        """Clear all active sessions (primarily for tests)."""
        with self._lock:
            self._staff_sessions.clear()


session_manager = SessionManager()


def extract_bearer_token(authorization: str | None) -> str | None:
    """Extract token from 'Authorization: Bearer <token>' header."""
    if not authorization or not isinstance(authorization, str):
        return None
    parts = authorization.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


def resolve_staff_context(
    authorization: str | None = None,
    cookie_token: str | None = None,
) -> SessionContext | None:
    """Authenticate a staff request via Bearer token or HttpOnly session cookie."""
    token = extract_bearer_token(authorization) or (cookie_token.strip() if cookie_token else None)
    return session_manager.verify_staff_token(token)


def resolve_public_client_context() -> SessionContext:
    """Resolve the strictly isolated public client context from server config only.

    Never accepts a client_id from chat messages or untrusted request parameters.
    """
    default_client = os.getenv("DEMO_CLIENT_ID", "PC-001").strip() or "PC-001"
    return SessionContext(
        role="client",
        client_id=default_client,
        staff_verified=False,
        username=None,
    )
