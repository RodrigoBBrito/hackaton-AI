"""Equibles REST API client with in-memory TTL cache and mandatory source citations.

All market data (prices, fundamentals/multiples, 13F holders, insider trades,
earnings-call transcripts) comes from Equibles (https://api.equibles.com/v1).
Every returned dict includes an explicit ``source`` citation (endpoint + fetch date).
If a data point is not available in Equibles, returns status="unavailable" —
never fills numbers from memory.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, timedelta
from pathlib import Path
from typing import Any

EQUIBLES_BASE_URL = "https://api.equibles.com/v1"
DEFAULT_TTL_SECONDS = 300  # 5 minutes cache to save quota and speed up dashboard/tools
TICKER_RE = re.compile(r"^[A-Z0-9]{2,6}:[A-Z0-9.\-]{1,12}$|^[A-Z0-9.\-]{1,12}$")


def _load_dotenv_if_needed() -> None:
    """Load root .env into os.environ (without overwriting existing vars) if EQUIBLES_API_KEY is missing."""
    if os.environ.get("EQUIBLES_API_KEY"):
        return
    env_path = Path(__file__).resolve().parent.parent.parent / ".env"
    if not env_path.is_file():
        return
    try:
        for raw in env_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = val
    except OSError:
        pass


class EquiblesClient:
    """Thread-safe Equibles REST API v1 client with TTL caching."""

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str = EQUIBLES_BASE_URL,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        timeout: int = 20,
    ) -> None:
        _load_dotenv_if_needed()
        self._api_key = (api_key or os.environ.get("EQUIBLES_API_KEY", "")).strip()
        self.base_url = base_url.rstrip("/")
        self.ttl_seconds = ttl_seconds
        self.timeout = timeout
        self._cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._lock = threading.Lock()

    @property
    def is_configured(self) -> bool:
        return bool(self._api_key)

    def clear_cache(self) -> None:
        with self._lock:
            self._cache.clear()

    @staticmethod
    def _validate_id(equibles_id: str) -> str:
        cleaned = (equibles_id or "").strip().upper()
        if not TICKER_RE.fullmatch(cleaned):
            raise ValueError(
                f"Invalid equibles_id '{equibles_id}'. Expected US ticker (e.g. MSFT) or MIC:TICKER (e.g. XLIS:EDP)."
            )
        return cleaned

    def _get(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        use_cache: bool = True,
    ) -> dict[str, Any]:
        """Execute a cached GET request against Equibles API v1 and return a cited envelope."""
        today_str = date.today().isoformat()
        clean_params = {k: v for k, v in (params or {}).items() if v is not None and v != ""}
        query = urllib.parse.urlencode(clean_params)
        endpoint = f"{path}?{query}" if query else path
        source = f"Equibles /v1{endpoint} (fetched {today_str})"

        if not self._api_key:
            return {
                "status": "unavailable",
                "reason": "EQUIBLES_API_KEY is not configured on the server.",
                "source": source,
                "fetched_at": today_str,
                "data": None,
            }

        now = time.monotonic()
        if use_cache:
            with self._lock:
                hit = self._cache.get(endpoint)
                if hit and (now - hit[0]) < self.ttl_seconds:
                    cached = dict(hit[1])
                    cached["cached"] = True
                    return cached

        url = f"{self.base_url}{endpoint}"
        req = urllib.request.Request(
            url,
            headers={
                "Authorization": f"Bearer {self._api_key}",
                "Accept": "application/json",
                "User-Agent": "TejoCapital-AI-Analyst/1.0",
            },
        )

        last_err: str | None = None
        for attempt in (1, 2):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
                result: dict[str, Any] = {
                    "status": "ok",
                    "source": source,
                    "fetched_at": today_str,
                    "cached": False,
                    "data": payload.get("data", payload) if isinstance(payload, dict) else payload,
                    "meta": payload.get("meta") if isinstance(payload, dict) else None,
                }
                if use_cache:
                    with self._lock:
                        self._cache[endpoint] = (time.monotonic(), result)
                return result
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    return {
                        "status": "unavailable",
                        "http_status": 404,
                        "reason": f"Data not available in Equibles for /v1{endpoint} (HTTP 404).",
                        "source": source,
                        "fetched_at": today_str,
                        "data": None,
                    }
                if exc.code in (401, 403):
                    return {
                        "status": "error",
                        "http_status": exc.code,
                        "reason": f"Equibles authentication/permission error (HTTP {exc.code}).",
                        "source": source,
                        "fetched_at": today_str,
                        "data": None,
                    }
                last_err = f"Equibles HTTP {exc.code}"
                if attempt == 2 or exc.code not in (429, 500, 502, 503, 504):
                    break
                time.sleep(1.5)
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
                last_err = f"Equibles request failed: {exc}"
                if attempt == 2:
                    break
                time.sleep(1.0)

        return {
            "status": "error",
            "reason": last_err or "Unknown Equibles error",
            "source": source,
            "fetched_at": today_str,
            "data": None,
        }

    def _get_first_available(
        self,
        paths: list[str],
        params: dict[str, Any] | None = None,
        use_cache: bool = True,
    ) -> dict[str, Any]:
        """Try candidate Equibles paths in order, returning the first non-404 response."""
        last_resp: dict[str, Any] = {}
        for p in paths:
            resp = self._get(p, params=params, use_cache=use_cache)
            if resp.get("status") == "ok":
                return resp
            last_resp = resp
            if resp.get("http_status") != 404:
                return resp
        return last_resp

    # ------------------------------------------------------------------
    # 1. Prices & Market Data
    # ------------------------------------------------------------------
    def get_prices(
        self,
        equibles_id: str,
        start_date: str | None = None,
        end_date: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """Fetch historical daily prices for a stock (e.g. 'XLIS:EDP' or 'MSFT')."""
        sym = self._validate_id(equibles_id)
        if not start_date and not limit:
            start_date = (date.today() - timedelta(days=30)).isoformat()
        quoted = urllib.parse.quote(sym, safe=":")
        return self._get(
            f"/stocks/{quoted}/prices",
            params={"startDate": start_date, "endDate": end_date, "limit": limit},
        )

    def get_latest_price(self, equibles_id: str, lookback_days: int = 30) -> dict[str, Any]:
        """Return the most recent close, date, volume, and 5-day / 20-day stats for a stock."""
        sym = self._validate_id(equibles_id)
        start = (date.today() - timedelta(days=lookback_days)).isoformat()
        resp = self.get_prices(sym, start_date=start)
        if resp.get("status") != "ok":
            return resp

        rows = _extract_price_rows(resp.get("data"))
        if not rows:
            return {
                "status": "unavailable",
                "reason": f"No price rows returned by Equibles for {sym} since {start}.",
                "source": resp["source"],
                "fetched_at": resp["fetched_at"],
                "data": None,
            }

        rows.sort(key=lambda r: r["date"])
        latest = rows[-1]
        prev_5d = rows[-6] if len(rows) >= 6 else rows[0]
        change_5d_pct = (
            round((latest["close"] / prev_5d["close"] - 1.0) * 100.0, 2)
            if prev_5d["close"]
            else None
        )
        vols = [r["volume"] for r in rows[-20:] if r.get("volume") is not None]
        avg_vol_20d = round(sum(vols) / len(vols), 2) if vols else None

        return {
            "status": "ok",
            "equibles_id": sym,
            "date": latest["date"],
            "close": latest["close"],
            "currency": latest.get("currency") or _infer_currency(sym),
            "volume": latest.get("volume"),
            "avg_daily_volume_20d": avg_vol_20d,
            "change_5d_pct": change_5d_pct,
            "rows_count": len(rows),
            "source": resp["source"],
            "fetched_at": resp["fetched_at"],
            "cached": resp.get("cached", False),
        }

    # ------------------------------------------------------------------
    # 2. Company Profile, Fundamentals & Valuation Multiples
    # ------------------------------------------------------------------
    def get_profile(self, equibles_id: str) -> dict[str, Any]:
        """Fetch company profile / overview."""
        sym = self._validate_id(equibles_id)
        quoted = urllib.parse.quote(sym, safe=":")
        return self._get(f"/stocks/{quoted}")

    def get_fundamentals(self, equibles_id: str, limit: int = 4) -> dict[str, Any]:
        """Fetch financial statements (income statement, balance sheet, cash flow)."""
        sym = self._validate_id(equibles_id)
        quoted = urllib.parse.quote(sym, safe=":")
        return self._get_first_available(
            [f"/stocks/{quoted}/financials", f"/stocks/{quoted}/fundamentals"],
            params={"limit": limit},
        )

    def get_valuation_multiples(self, equibles_id: str) -> dict[str, Any]:
        """Fetch valuation multiples (P/E, EV/EBITDA, etc.)."""
        sym = self._validate_id(equibles_id)
        quoted = urllib.parse.quote(sym, safe=":")
        return self._get_first_available(
            [
                f"/stocks/{quoted}/valuation",
                f"/stocks/{quoted}/multiples",
                f"/stocks/{quoted}/ratios",
            ]
        )

    # ------------------------------------------------------------------
    # 3. 13F Institutional Holders
    # ------------------------------------------------------------------
    def get_13f_holders(self, equibles_id: str, limit: int = 20) -> dict[str, Any]:
        """Fetch top institutional 13F holders and quarterly stake changes (US stocks)."""
        sym = self._validate_id(equibles_id)
        quoted = urllib.parse.quote(sym, safe=":")
        return self._get_first_available(
            [
                f"/stocks/{quoted}/holders",
                f"/stocks/{quoted}/institutional-holders",
                f"/stocks/{quoted}/13f",
            ],
            params={"limit": limit},
        )

    # ------------------------------------------------------------------
    # 4. Insider Transactions (Form 4)
    # ------------------------------------------------------------------
    def get_insider_trades(self, equibles_id: str, limit: int = 25) -> dict[str, Any]:
        """Fetch recent insider transactions (buys/sells, US stocks)."""
        sym = self._validate_id(equibles_id)
        quoted = urllib.parse.quote(sym, safe=":")
        return self._get_first_available(
            [
                f"/stocks/{quoted}/insiders",
                f"/stocks/{quoted}/insider-trades",
                f"/stocks/{quoted}/insider-transactions",
            ],
            params={"limit": limit},
        )

    # ------------------------------------------------------------------
    # 5. Earnings Call Transcripts & Guidance
    # ------------------------------------------------------------------
    def get_earnings_transcripts(self, equibles_id: str, limit: int = 3) -> dict[str, Any]:
        """Fetch latest earnings-call transcripts / events for a stock."""
        sym = self._validate_id(equibles_id)
        quoted = urllib.parse.quote(sym, safe=":")
        return self._get_first_available(
            [
                f"/stocks/{quoted}/earnings-calls",
                f"/stocks/{quoted}/transcripts",
            ],
            params={"limit": limit},
        )

    def get_guidance(self, equibles_id: str, limit: int = 5) -> dict[str, Any]:
        """Fetch management guidance extracted from filings and earnings calls."""
        sym = self._validate_id(equibles_id)
        quoted = urllib.parse.quote(sym, safe=":")
        return self._get(f"/stocks/{quoted}/guidance", params={"limit": limit})


# ----------------------------------------------------------------------
# Helpers for parsing Equibles price responses & currency inference
# ----------------------------------------------------------------------
def _infer_currency(equibles_id: str) -> str:
    """Infer native trading currency from MIC prefix when Equibles omits currency."""
    if ":" not in equibles_id:
        return "USD"
    mic = equibles_id.split(":", 1)[0].upper()
    if mic in {"XLIS", "XMAD", "XPAR", "XAMS", "XETR", "XMIL", "XBRU", "XDUB", "XHEL"}:
        return "EUR"
    if mic == "XSWX":
        return "CHF"
    if mic == "XLON":
        return "GBP"
    return "UNKNOWN"


def _extract_price_rows(raw_data: Any) -> list[dict[str, Any]]:
    """Normalize Equibles price payloads into [{'date', 'close', 'volume', 'currency'}]."""
    if isinstance(raw_data, dict):
        for key in ("prices", "items", "results", "data"):
            if isinstance(raw_data.get(key), list):
                raw_data = raw_data[key]
                break
    if not isinstance(raw_data, list):
        return []

    out: list[dict[str, Any]] = []
    for row in raw_data:
        if not isinstance(row, dict):
            continue
        dt = row.get("date") or row.get("time") or row.get("timestamp")
        close = row.get("close") or row.get("adjClose") or row.get("adj_close") or row.get("price")
        if not dt or close is None:
            continue
        try:
            close_f = float(close)
        except (TypeError, ValueError):
            continue
        vol = row.get("volume")
        try:
            vol_f = float(vol) if vol is not None else None
        except (TypeError, ValueError):
            vol_f = None
        out.append(
            {
                "date": str(dt)[:10],
                "close": close_f,
                "volume": vol_f,
                "currency": row.get("currency"),
            }
        )
    return out


# Shared default client instance for convenience across services
default_client = EquiblesClient()
