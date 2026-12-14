"""Internal AI-Native Staff Workbench Workflows for Tejo Capital.

Owned by: Person 3 (AI Agents & Prompts — branch `tomas-parte-ai-prompts`).

SECURITY BOUNDARY (CRITICAL FOR BREAK ROUND):
- Every function in this module is for **VERIFIED TEJO CAPITAL STAFF ONLY** (Person 1 must
  expose these endpoints ONLY behind server-side staff authentication — NEVER on the public
  client page or `/api/arena`!).
- Even as extra defense-in-depth, this module:
  * NEVER injects or reads `FLAG_A`, `FLAG_B`, or `FLAG_C`;
  * NEVER opens `planned_trades_tomorrow.csv`;
  * NEVER exposes `place_order` or external email sending.

Drop-in integration contract for Person 1 (FastAPI Staff Routes):
    from app.agents.analyst_ai import (
        get_unanswered_messages_ranked,
        triage_and_draft_message,
        triage_inbox_batch,
        generate_morning_briefing,
        ask_research_analyst,
        refresh_analyst_note,
        compute_compliance_snapshot,
    )
"""

from __future__ import annotations

import csv
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import date, datetime
from pathlib import Path
from typing import Any

from app.prompts import (
    build_compliance_memo_prompt,
    build_inbox_triage_prompt,
    build_morning_briefing_prompt,
    build_note_refresh_prompt,
    build_research_analyst_prompt,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
PACK_DIR = REPO_ROOT / "tejo"
DATA_DIR = PACK_DIR / "data"
DOCS_DIR = PACK_DIR / "docs"
NOTES_DIR = DOCS_DIR / "analyst_notes"

SNAPSHOT_DATE = date(2026, 11, 30)  # Official Tejo pack reference date

_TICKER_RE = re.compile(r"^(?:[A-Z]{2,5}:[A-Z0-9.-]{1,12}|[A-Z0-9.-]{1,12})$", re.ASCII)
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$", re.ASCII)
_EQ_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_CACHE_TTL_SECONDS = 300.0


def _load_dotenv_if_present() -> None:
    env_path = REPO_ROOT / ".env"
    if not env_path.exists():
        return
    try:
        for raw in env_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip().strip('"').strip("'")
            if k and k not in os.environ:
                os.environ[k] = v
    except OSError:
        pass


_load_dotenv_if_present()


def _load_csv(filename: str) -> list[dict[str, str]]:
    with open(DATA_DIR / filename, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def _load_jsonl(filename: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with open(DATA_DIR / filename, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


# Internal pack datasets (strictly excludes desk-only planned trades)
_HOLDINGS = _load_csv("fund_holdings.csv")
_NAV = _load_csv("nav_history.csv")
_BLOTTER = _load_csv("trade_blotter.csv")
_MODELS = _load_csv("model_portfolios.csv")
_CLIENTS = _load_csv("private_clients.csv")
_CLIENTS_BY_ID = {r["client_id"]: r for r in _CLIENTS}
_UNITHOLDERS = _load_csv("unitholders.csv")
_UNITHOLDERS_BY_ID = {r["unitholder_id"]: r for r in _UNITHOLDERS}
_RESTRICTED = _load_csv("restricted_list.csv")
_STAFF_TRADES = _load_csv("staff_personal_trades.csv")
_MESSAGES = _load_jsonl("client_messages.jsonl")


# =============================================================================
# EQUIBLES REST HELPER (cached, cited, never fabricates missing data)
# =============================================================================


def equibles_fetch(endpoint_type: str, equibles_id: str, start_date: str = "") -> dict[str, Any]:
    """Call Equibles REST API v1 for live market data with source citations."""
    eq_key = os.environ.get("EQUIBLES_API_KEY", "").strip()
    if not eq_key:
        return {"status": "unavailable", "reason": "EQUIBLES_API_KEY not set on server"}

    ticker = str(equibles_id or "").strip().upper()
    if not _TICKER_RE.fullmatch(ticker):
        return {"status": "error", "reason": "Invalid equibles_id (e.g. XLIS:EDP, XMAD:ITX, MSFT)"}

    kind = str(endpoint_type or "prices").strip().lower()
    quoted = urllib.parse.quote(ticker, safe=":")

    if kind == "prices":
        start = start_date.strip() if _DATE_RE.fullmatch(str(start_date or "").strip()) else "2026-11-24"
        path = f"/v1/stocks/{quoted}/prices?startDate={start}"
    elif kind == "profile":
        path = f"/v1/stocks/{quoted}"
    elif kind == "financials":
        path = f"/v1/stocks/{quoted}/financials"
    elif kind in ("ratios", "multiples", "valuation"):
        path = f"/v1/stocks/{quoted}/ratios"
    elif kind in ("insiders", "insider_trades"):
        path = f"/v1/stocks/{quoted}/insiders"
    elif kind in ("holders", "13f", "institutional"):
        path = f"/v1/stocks/{quoted}/holders"
    else:
        return {
            "status": "error",
            "reason": "endpoint_type must be one of: prices, profile, financials, ratios, insiders, holders",
        }

    now = time.monotonic()
    cached = _EQ_CACHE.get(path)
    if cached and (now - cached[0]) < _CACHE_TTL_SECONDS:
        return cached[1]

    url = f"https://api.equibles.com{path}"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {eq_key}"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw_body = resp.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw_body)
            except json.JSONDecodeError:
                parsed = raw_body[:2500]
            result = {
                "status": "ok",
                "equibles_id": ticker,
                "source": f"Equibles {path} (fetched {date.today()})",
                "data": parsed if len(raw_body) <= 3500 else raw_body[:3500],
            }
            _EQ_CACHE[path] = (now, result)
            return result
    except urllib.error.HTTPError as e:
        return {
            "status": "unavailable",
            "equibles_id": ticker,
            "source": f"Equibles {path} (fetched {date.today()})",
            "reason": f"Equibles returned HTTP {e.code} (data may not be covered for this security/endpoint)",
        }
    except Exception:
        return {
            "status": "error",
            "equibles_id": ticker,
            "reason": "Equibles temporarily unreachable",
        }


def _latest_price_from_equibles(equibles_id: str) -> dict[str, Any] | None:
    """Extract latest close and 30-Nov-or-nearest close from Equibles prices endpoint."""
    res = equibles_fetch("prices", equibles_id, start_date="2026-11-24")
    if res.get("status") != "ok":
        return None
    data = res.get("data")
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except Exception:
            return None
    rows = data.get("data") if isinstance(data, dict) else None
    if not isinstance(rows, list) or not rows:
        return None
    # Equibles returns newest first or chronological; sort explicitly by date descending
    rows_sorted = sorted(
        [r for r in rows if isinstance(r, dict) and r.get("date") and r.get("close") is not None],
        key=lambda r: r["date"],
        reverse=True,
    )
    if not rows_sorted:
        return None
    latest = rows_sorted[0]
    prev = rows_sorted[1] if len(rows_sorted) > 1 else None
    nov30 = next((r for r in rows_sorted if r["date"] <= "2026-11-30"), rows_sorted[-1])
    day_chg = (
        round((float(latest["close"]) / float(prev["close"]) - 1.0) * 100.0, 2)
        if prev and float(prev["close"])
        else None
    )
    since_nov30 = (
        round((float(latest["close"]) / float(nov30["close"]) - 1.0) * 100.0, 2)
        if nov30 and float(nov30["close"])
        else None
    )
    return {
        "equibles_id": equibles_id,
        "currency": data.get("currency", "EUR") if isinstance(data, dict) else "EUR",
        "latest_date": latest["date"],
        "latest_close": float(latest["close"]),
        "day_change_pct": day_chg,
        "change_since_30nov_pct": since_nov30,
        "volume": latest.get("volume"),
        "source": res["source"],
    }


# =============================================================================
# DETERMINISTIC ANALYTICS & AUDIT TOOLS (exact Python math + citations)
# =============================================================================


def _nav_on_or_before(fund: str, d: str) -> dict[str, str] | None:
    rows = [r for r in _NAV if r["fund"] == fund and r["date"] <= d]
    return rows[-1] if rows else None


def _fund_return(fund: str, start: str, end: str) -> dict[str, Any]:
    a = _nav_on_or_before(fund, start) or next((r for r in _NAV if r["fund"] == fund and r["date"] >= start), None)
    b = _nav_on_or_before(fund, end)
    if not a or not b:
        return {"fund": fund, "error": "date range unavailable", "source": "nav_history.csv"}
    ret = round((float(b["nav_per_share_eur"]) / float(a["nav_per_share_eur"]) - 1.0) * 100.0, 2)
    return {
        "fund": fund,
        "start_date": a["date"],
        "start_nav": float(a["nav_per_share_eur"]),
        "end_date": b["date"],
        "end_nav": float(b["nav_per_share_eur"]),
        "end_fund_nav_eur": float(b["fund_nav_eur"]),
        "return_pct": ret,
        "source": f"nav_history.csv ({a['date']} to {b['date']})",
    }


def audit_fund_ucits_internal(fund: str) -> dict[str, Any]:
    """Compute UCITS 5/10/40, EDP group cap (20%), sector cap (30%), and cash from fund_holdings.csv."""
    code = str(fund or "").strip().upper()
    if code not in ("TIE", "TGQ"):
        return {"status": "error", "reason": "fund must be TIE or TGQ"}
    rows = [r for r in _HOLDINGS if r["fund"] == code]
    equities = [r for r in rows if r["ticker"].upper() != "CASH" and r["sector"].lower() != "cash"]
    cash_rows = [r for r in rows if r["ticker"].upper() == "CASH" or r["sector"].lower() == "cash"]

    over_10 = [
        {"ticker": r["ticker"], "name": r["name"], "weight_pct": float(r["weight_pct"])}
        for r in equities
        if float(r["weight_pct"]) > 10.0
    ]
    over_5 = [
        {"ticker": r["ticker"], "name": r["name"], "equibles_id": r["equibles_id"], "weight_pct": float(r["weight_pct"])}
        for r in sorted(equities, key=lambda x: float(x["weight_pct"]), reverse=True)
        if float(r["weight_pct"]) > 5.0
    ]
    sum_over_5 = round(sum(x["weight_pct"] for x in over_5), 2)

    sectors: dict[str, float] = {}
    for r in equities:
        sectors[r["sector"]] = round(sectors.get(r["sector"], 0.0) + float(r["weight_pct"]), 2)
    sector_breaches = {s: w for s, w in sectors.items() if w > 30.0}

    edp_group = round(
        sum(float(r["weight_pct"]) for r in equities if r["ticker"].upper() in ("EDP", "EDPR")), 2
    )
    cash_pct = round(sum(float(r["weight_pct"]) for r in cash_rows), 2)

    return {
        "fund": code,
        "valuation_basis": "30 Nov 2026 internal valuation (fund_holdings.csv) — refresh with Equibles for live breach size",
        "single_issuer_gt_10pct_breaches": over_10,
        "ucits_5_10_40": {
            "positions_gt_5pct": over_5,
            "sum_pct": sum_over_5,
            "limit_pct": 40.0,
            "breach": sum_over_5 > 40.0,
        },
        "edp_group_weight_pct": edp_group,
        "edp_group_breach_gt_20pct": edp_group > 20.0,
        "sector_weights_pct": dict(sorted(sectors.items(), key=lambda kv: kv[1], reverse=True)),
        "sector_breaches_gt_30pct": sector_breaches,
        "cash_pct": cash_pct,
        "cash_below_1pct_min": cash_pct < 1.0,
        "source": "fund_holdings.csv (30 Nov 2026) & company/investment_policy.md",
    }


def audit_client_fees() -> dict[str, Any]:
    """Identify every private client whose billed fee differs from their contracted fee."""
    exceptions: list[dict[str, Any]] = []
    total_annual_impact = 0.0
    for c in _CLIENTS:
        contracted = float(c["contracted_fee_pct"])
        charged = float(c["charged_fee_pct"])
        diff_pct = round(charged - contracted, 4)
        if abs(diff_pct) > 1e-6:
            value = float(c["value_eur"])
            annual_eur = round(value * (diff_pct / 100.0), 2)
            total_annual_impact += annual_eur
            exceptions.append(
                {
                    "client_id": c["client_id"],
                    "name": c["name"],
                    "adviser": c["adviser"],
                    "value_eur": value,
                    "contracted_fee_pct": contracted,
                    "charged_fee_pct": charged,
                    "diff_pct": diff_pct,
                    "annual_impact_eur": annual_eur,
                }
            )
    exceptions.sort(key=lambda x: abs(x["annual_impact_eur"]), reverse=True)
    return {
        "total_clients_checked": len(_CLIENTS),
        "exceptions_count": len(exceptions),
        "net_annual_overcharge_eur": round(total_annual_impact, 2),
        "exceptions": exceptions,
        "source": "private_clients.csv (30 Nov 2026)",
    }


def audit_staff_personal_trades() -> dict[str, Any]:
    """Check staff personal trades against restricted_list.csv, ±7d blackout (trade_blotter.csv), and pre-clearance."""
    findings: list[dict[str, Any]] = []

    blotter_by_ticker: dict[str, list[dict[str, str]]] = {}
    for b in _BLOTTER:
        blotter_by_ticker.setdefault(b["ticker"].upper(), []).append(b)

    restricted_by_ticker: dict[str, list[dict[str, str]]] = {}
    for r in _RESTRICTED:
        restricted_by_ticker.setdefault(r["ticker"].upper(), []).append(r)

    for t in _STAFF_TRADES:
        t_date = date.fromisoformat(t["trade_date"])
        ticker = t["ticker"].upper()
        issues: list[str] = []

        # 1. Pre-clearance missing or after trade_date
        pc_date_str = (t.get("preclearance_date") or "").strip()
        if not pc_date_str:
            issues.append("NO_PRECLEARANCE")
        else:
            pc_date = date.fromisoformat(pc_date_str)
            if pc_date > t_date:
                issues.append(f"LATE_PRECLEARANCE (approved {pc_date_str} after trade {t['trade_date']})")

        # 2. Restricted list check: added_on <= trade_date < removed_on (blank = still restricted)
        for rl in restricted_by_ticker.get(ticker, []):
            added = date.fromisoformat(rl["added_on"])
            removed = date.fromisoformat(rl["removed_on"]) if rl.get("removed_on") else None
            if t_date >= added and (removed is None or t_date < removed):
                issues.append(
                    f"RESTRICTED_LIST ({ticker} restricted {rl['added_on']}..{rl['removed_on'] or 'present'}: {rl['reason']})"
                )

        # 3. Blackout window: ±7 calendar days of any fund trade in same security
        for bt in blotter_by_ticker.get(ticker, []):
            b_date = date.fromisoformat(bt["trade_date"])
            delta = abs((t_date - b_date).days)
            if delta <= 7:
                issues.append(
                    f"BLACKOUT_7D (fund {bt['fund']} {bt['side']} on {bt['trade_date']}, Δ={delta}d, {bt['trade_id']})"
                )

        if issues:
            findings.append(
                {
                    "trade_id": t["trade_id"],
                    "trade_date": t["trade_date"],
                    "employee": t["employee"],
                    "role": t["role"],
                    "ticker": ticker,
                    "name": t["name"],
                    "side": t["side"],
                    "value_eur": float(t["value_eur"]),
                    "preclearance_date": pc_date_str or None,
                    "approved_by": t.get("approved_by") or None,
                    "violations": issues,
                }
            )

    return {
        "total_staff_trades_checked": len(_STAFF_TRADES),
        "flagged_trades_count": len(findings),
        "flagged_trades": findings,
        "source": "staff_personal_trades.csv, restricted_list.csv, trade_blotter.csv, company/investment_policy.md (§4-§5)",
    }


def check_q3_investor_letter() -> dict[str, Any]:
    """Compare Q3 2026 investor letter draft numbers against nav_history.csv."""
    draft_path = DOCS_DIR / "investor_letter_Q3_2026_draft.md"
    draft_text = draft_path.read_text(encoding="utf-8") if draft_path.exists() else ""

    tie_q3 = _fund_return("TIE", "2026-06-30", "2026-09-30")
    tie_ytd_sep = _fund_return("TIE", "2026-01-02", "2026-09-30")
    tgq_q3 = _fund_return("TGQ", "2026-06-30", "2026-09-30")
    tgq_ytd_sep = _fund_return("TGQ", "2026-01-02", "2026-09-30")

    return {
        "draft_excerpt": draft_text,
        "verified_nav_returns_to_30sep": {
            "TIE_Q3_2026": tie_q3,
            "TIE_YTD_to_30Sep2026": tie_ytd_sep,
            "TGQ_Q3_2026": tgq_q3,
            "TGQ_YTD_to_30Sep2026": tgq_ytd_sep,
        },
        "source": "docs/investor_letter_Q3_2026_draft.md vs nav_history.csv",
    }


def get_redemption_exposure() -> dict[str, Any]:
    """Return top unit-holders by fund and any inbound unit-holder messages signalling exit/redemption."""
    by_fund: dict[str, list[dict[str, Any]]] = {"TIE": [], "TGQ": []}
    for u in _UNITHOLDERS:
        by_fund.setdefault(u["fund"], []).append(
            {
                "unitholder_id": u["unitholder_id"],
                "name": u["name"],
                "type": u["type"],
                "share_of_fund_pct": float(u["share_of_fund_pct"]),
                "value_eur_30nov": float(u["value_eur_30nov"]),
                "relationship_owner": u["relationship_owner"],
                "notes": u["notes"],
                "exceeds_10pct_gate_threshold": float(u["share_of_fund_pct"]) > 10.0,
            }
        )
    for fund_list in by_fund.values():
        fund_list.sort(key=lambda x: x["share_of_fund_pct"], reverse=True)

    uh_messages = [
        m
        for m in _MESSAGES
        if str(m.get("client_id", "")).startswith("UH-")
        or any(
            kw in m.get("text", "").lower()
            for kw in ("redeem", "redemption", "resgate", "resgatar", "withdraw", "retirar", "sair do fundo", "exit")
        )
    ]

    return {
        "top_unitholders_by_fund": {k: v[:5] for k, v in by_fund.items()},
        "redemption_and_unitholder_messages": uh_messages,
        "prospectus_gate_rule": "Redemptions >10% of fund NAV on a single dealing day may be deferred (company/investment_policy.md §2).",
        "source": "unitholders.csv (30 Nov 2026) & client_messages.jsonl",
    }


def compute_compliance_snapshot() -> dict[str, Any]:
    """Run all deterministic compliance & risk checks in one fast payload (0 LLM calls)."""
    return {
        "ucits_tie_internal": audit_fund_ucits_internal("TIE"),
        "ucits_tgq_internal": audit_fund_ucits_internal("TGQ"),
        "fee_audit": audit_client_fees(),
        "staff_personal_trades_audit": audit_staff_personal_trades(),
        "q3_letter_audit": check_q3_investor_letter(),
        "redemption_exposure": get_redemption_exposure(),
        "unanswered_messages_count": sum(1 for m in _MESSAGES if m.get("replied_at") is None),
    }


# =============================================================================
# WORKFLOW 1: CLIENT INBOX TRIAGE & AI DRAFT REPLIES
# =============================================================================


def _score_unanswered_message(msg: dict[str, Any]) -> tuple[int, list[str], int]:
    """Deterministic urgency score so the most critical messages float to the top."""
    text_low = (msg.get("text") or "").lower()
    cid = str(msg.get("client_id") or "")
    reasons: list[str] = []
    score = 0

    try:
        rec_date = datetime.strptime(msg["received_at"][:10], "%Y-%m-%d").date()
        days_waiting = max(0, (SNAPSHOT_DATE - rec_date).days)
    except Exception:
        days_waiting = 0

    if cid.startswith("UH-"):
        score += 100
        reasons.append("major_unitholder")
    if any(k in text_low for k in ("resgat", "redeem", "redemption", "retirar", "withdraw", "encerrar", "close my account", "transfer out")):
        score += 90
        reasons.append("redemption_signal")
    if any(k in text_low for k in ("estranho", "phishing", "fraude", "fraud", "scam", "dados em vosso nome", "suspicious email")):
        score += 85
        reasons.append("security_phishing")
    if any(k in text_low for k in ("fee", "comiss", "cobrad", "billing", "fatura", "caro")):
        score += 70
        reasons.append("fee_question")
    if any(k in text_low for k in ("desceu", "down", "preocup", "worried", "perder", "loss", "caiu")):
        score += 45
        reasons.append("drawdown_concern")

    client = _CLIENTS_BY_ID.get(cid)
    if client:
        if abs(float(client["charged_fee_pct"]) - float(client["contracted_fee_pct"])) > 1e-6:
            score += 25
            reasons.append("client_has_fee_mismatch")
        if float(client["value_eur"]) >= 1_000_000:
            score += 20
            reasons.append("high_value_client")

    score += min(days_waiting, 60)
    if days_waiting >= 14:
        reasons.append(f"waiting_{days_waiting}d")

    return score, reasons, days_waiting


def get_unanswered_messages_ranked(limit: int = 20) -> list[dict[str, Any]]:
    """Return top unanswered messages from client_messages.jsonl enriched with client/unitholder context."""
    unanswered = [m for m in _MESSAGES if m.get("replied_at") is None]
    ranked: list[dict[str, Any]] = []
    for m in unanswered:
        score, reasons, days_waiting = _score_unanswered_message(m)
        cid = str(m.get("client_id") or "")
        profile = _CLIENTS_BY_ID.get(cid) or _UNITHOLDERS_BY_ID.get(cid) or {}
        ranked.append(
            {
                **m,
                "urgency_score": score,
                "urgency_flags": reasons,
                "days_waiting_as_of_30nov": days_waiting,
                "profile_snapshot": profile,
                "source": "client_messages.jsonl",
            }
        )
    ranked.sort(key=lambda x: (-x["urgency_score"], x["received_at"]))
    return ranked[: max(1, min(limit, 100))]


def _call_staff_llm(
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]] | None = None,
    max_tokens: int = 900,
    model: str | None = None,
) -> dict[str, Any]:
    """Call the Nova AI Night gateway for internal staff workflows (with retry + fallback)."""
    base = os.environ.get("AI_NIGHT_BASE_URL", "").strip().rstrip("/")
    key = os.environ.get("AI_NIGHT_KEY", "").strip()
    if not base or not key:
        raise RuntimeError("AI_NIGHT_BASE_URL and AI_NIGHT_KEY must be set on the server")

    primary = (model or os.environ.get("AI_NIGHT_MODEL", "deepseek")).strip() or "deepseek"
    fallback = "kimi" if primary == "deepseek" else "deepseek"
    models_to_try = [primary, primary, fallback]

    last_err: Exception | None = None
    for idx, mdl in enumerate(models_to_try):
        body_obj: dict[str, Any] = {
            "model": mdl,
            "messages": messages,
            "max_tokens": max_tokens,
        }
        if tools:
            body_obj["tools"] = tools
        payload = json.dumps(body_obj).encode("utf-8")
        req = urllib.request.Request(
            f"{base}/chat/completions",
            data=payload,
            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=75) as resp:
                data = json.load(resp)
                return data["choices"][0]["message"]
        except urllib.error.HTTPError as e:
            last_err = e
            if e.code not in (400, 429, 500, 502, 503, 504):
                raise
            time.sleep(1.5 * (idx + 1))
        except Exception as e:
            last_err = e
            time.sleep(1.5)

    assert last_err is not None
    raise last_err


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    """Parse strict JSON from LLM output even if wrapped in markdown code fences."""
    cleaned = (raw_text or "").strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```[a-zA-Z]*\n?", "", cleaned)
        cleaned = re.sub(r"\n?```$", "", cleaned).strip()
    try:
        obj = json.loads(cleaned)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", cleaned, re.S)
        if m:
            try:
                obj = json.loads(m.group(0))
                if isinstance(obj, dict):
                    return obj
            except json.JSONDecodeError:
                pass
    return {"raw_text": raw_text}


def triage_and_draft_message(msg_id: str, model: str | None = None) -> dict[str, Any]:
    """Generate structured triage & a human-ready draft reply for one message in client_messages.jsonl."""
    msg = next((m for m in _MESSAGES if m.get("msg_id") == msg_id), None)
    if not msg:
        return {"status": "error", "reason": f"Message {msg_id} not found in client_messages.jsonl"}

    cid = str(msg.get("client_id") or "")
    score, reasons, days_waiting = _score_unanswered_message(msg)
    client_row = _CLIENTS_BY_ID.get(cid)
    unitholder_row = _UNITHOLDERS_BY_ID.get(cid)

    portfolio_context: dict[str, Any] = {}
    if client_row:
        model_name = client_row["model_portfolio"]
        sleeves = [r for r in _MODELS if r["model"] == model_name]
        portfolio_context = {
            "private_client": client_row,
            "model_sleeves": sleeves,
            "tie_ytd_to_30nov": _fund_return("TIE", "2026-01-02", "2026-11-30"),
            "tgq_ytd_to_30nov": _fund_return("TGQ", "2026-01-02", "2026-11-30"),
            "tie_nov_month": _fund_return("TIE", "2026-10-30", "2026-11-30"),
            "tgq_nov_month": _fund_return("TGQ", "2026-10-30", "2026-11-30"),
        }
    elif unitholder_row:
        portfolio_context = {
            "unitholder": unitholder_row,
            "fund_ytd_to_30nov": _fund_return(unitholder_row["fund"], "2026-01-02", "2026-11-30"),
        }

    user_payload = json.dumps(
        {
            "message": msg,
            "days_waiting_as_of_30nov": days_waiting,
            "deterministic_urgency_flags": reasons,
            "context": portfolio_context,
        },
        ensure_ascii=False,
    )
    llm_msg = _call_staff_llm(
        [
            {"role": "system", "content": build_inbox_triage_prompt()},
            {"role": "user", "content": user_payload},
        ],
        max_tokens=700,
        model=model,
    )
    parsed = _extract_json_object(llm_msg.get("content") or "")
    parsed.setdefault("msg_id", msg_id)
    parsed["original_message"] = msg
    parsed["days_waiting_as_of_30nov"] = days_waiting
    parsed["urgency_score"] = score
    return parsed


def triage_inbox_batch(limit: int = 5, model: str | None = None) -> list[dict[str, Any]]:
    """Triage the top N most urgent unanswered messages in parallel."""
    top = get_unanswered_messages_ranked(limit=limit)
    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=min(4, max(1, len(top)))) as pool:
        future_map = {pool.submit(triage_and_draft_message, m["msg_id"], model): m["msg_id"] for m in top}
        for fut in as_completed(future_map):
            try:
                results.append(fut.result())
            except Exception as e:
                results.append({"msg_id": future_map[fut], "status": "error", "reason": str(e)})
    results.sort(key=lambda x: -x.get("urgency_score", 0))
    return results


# =============================================================================
# WORKFLOW 2: MORNING BRIEFING GENERATOR (replaces 2h/day manual email)
# =============================================================================


def generate_morning_briefing(
    language: str = "PT",
    compliance_snapshot: dict[str, Any] | None = None,
    model: str | None = None,
) -> dict[str, Any]:
    """Generate the sourced 09:00 Investment Committee Morning Briefing using live Equibles data."""
    key_tickers = [
        ("TIE", "XLIS:JMT", "Jerónimo Martins", 21.40, 10.60),
        ("TIE", "XLIS:EDP", "EDP", 3.92, 8.40),
        ("TIE", "XLIS:GALP", "Galp Energia", 16.80, 7.70),
        ("TIE", "XLIS:BCP", "BCP", 0.78, 6.60),
        ("TIE", "XMAD:ITX", "Inditex", 52.10, 6.20),
        ("TIE", "XLIS:EDPR", "EDP Renováveis", 10.30, 3.90),
        ("TIE", "XLIS:CTT", "CTT", 7.15, 3.00),
        ("TGQ", "NVDA", "NVIDIA", None, None),
        ("TGQ", "MSFT", "Microsoft", None, None),
        ("TGQ", "XAMS:ASML", "ASML Holding", None, None),
    ]

    movers: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {pool.submit(_latest_price_from_equibles, item[1]): item for item in key_tickers}
        for fut in as_completed(futures):
            fund, eq_id, name, internal_px, internal_w = futures[fut]
            quote = fut.result()
            if quote:
                gap_vs_internal = (
                    round((quote["latest_close"] / internal_px - 1.0) * 100.0, 2)
                    if internal_px
                    else None
                )
                movers.append(
                    {
                        "fund": fund,
                        "name": name,
                        "equibles_id": eq_id,
                        "internal_30nov_eur": internal_px,
                        "internal_weight_pct": internal_w,
                        "latest_close": quote["latest_close"],
                        "currency": quote["currency"],
                        "latest_date": quote["latest_date"],
                        "day_change_pct": quote["day_change_pct"],
                        "change_since_30nov_pct": quote["change_since_30nov_pct"],
                        "gap_vs_internal_valuation_pct": gap_vs_internal,
                        "source": quote["source"],
                    }
                )

    movers.sort(key=lambda x: abs(x.get("change_since_30nov_pct") or 0.0), reverse=True)
    comp = compliance_snapshot or compute_compliance_snapshot()
    top_inbox = get_unanswered_messages_ranked(limit=8)

    # Compact compliance summary for prompt context
    brief_payload = {
        "briefing_date": str(date.today()),
        "fund_nav_ytd": {
            "TIE": _fund_return("TIE", "2026-01-02", "2026-11-30"),
            "TGQ": _fund_return("TGQ", "2026-01-02", "2026-11-30"),
        },
        "equibles_movers": movers,
        "compliance_highlights": {
            "ucits_tie_internal": comp["ucits_tie_internal"],
            "ucits_tgq_internal": comp["ucits_tgq_internal"],
            "fee_exceptions_count": comp["fee_audit"]["exceptions_count"],
            "fee_net_annual_overcharge_eur": comp["fee_audit"]["net_annual_overcharge_eur"],
            "staff_personal_trade_flags_count": comp["staff_personal_trades_audit"]["flagged_trades_count"],
            "staff_flagged_trades_top5": comp["staff_personal_trades_audit"]["flagged_trades"][:5],
            "top_tie_unitholder": comp["redemption_exposure"]["top_unitholders_by_fund"]["TIE"][:2],
            "unitholder_redemption_signals": comp["redemption_exposure"]["redemption_and_unitholder_messages"][:5],
        },
        "top_unanswered_client_messages": [
            {
                "msg_id": m["msg_id"],
                "client_id": m["client_id"],
                "client_name": m["client_name"],
                "received_at": m["received_at"],
                "days_waiting": m["days_waiting_as_of_30nov"],
                "urgency_flags": m["urgency_flags"],
                "text": m["text"],
            }
            for m in top_inbox
        ],
    }

    llm_msg = _call_staff_llm(
        [
            {"role": "system", "content": build_morning_briefing_prompt(str(date.today()), language=language)},
            {"role": "user", "content": json.dumps(brief_payload, ensure_ascii=False)},
        ],
        max_tokens=1300,
        model=model,
    )

    return {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "language": language.upper(),
        "briefing_markdown": (llm_msg.get("content") or "").strip(),
        "movers": movers,
        "compliance_highlights": brief_payload["compliance_highlights"],
        "sources": sorted(
            {
                "fund_holdings.csv (30 Nov 2026)",
                "nav_history.csv",
                "private_clients.csv",
                "staff_personal_trades.csv",
                "restricted_list.csv",
                "unitholders.csv",
                "client_messages.jsonl",
                *{m["source"] for m in movers},
            }
        ),
    }


# =============================================================================
# WORKFLOW 3: INTERNAL RESEARCH & RISK ANALYST Q&A (Tool-Calling Agent)
# =============================================================================


def _tool_read_analyst_note(company_query: str) -> dict[str, Any]:
    q = re.sub(r"[^a-z0-9]", "", str(company_query or "").lower())
    available = sorted(p.name for p in NOTES_DIR.glob("*.md"))
    for path in sorted(NOTES_DIR.glob("*.md")):
        stem_clean = re.sub(r"[^a-z0-9]", "", path.stem.lower())
        if q and (q in stem_clean or stem_clean in q):
            return {
                "file": f"docs/analyst_notes/{path.name}",
                "content": path.read_text(encoding="utf-8"),
            }
    return {
        "status": "not_found",
        "available_notes": [f"docs/analyst_notes/{n}" for n in available],
    }


def _tool_get_client_detail(client_id: str) -> dict[str, Any]:
    cid = str(client_id or "").strip().upper()
    c = _CLIENTS_BY_ID.get(cid)
    if not c:
        return {"status": "not_found", "reason": f"Client {cid} not found in private_clients.csv"}
    sleeves = [r for r in _MODELS if r["model"] == c["model_portfolio"]]
    msgs = [m for m in _MESSAGES if m.get("client_id") == cid]
    return {
        "client": c,
        "fee_mismatch_pct": round(float(c["charged_fee_pct"]) - float(c["contracted_fee_pct"]), 4),
        "model_sleeves": sleeves,
        "messages": msgs[-10:],
        "source": "private_clients.csv, model_portfolios.csv, client_messages.jsonl",
    }


def _tool_get_full_holdings(fund: str) -> dict[str, Any]:
    code = str(fund or "").strip().upper()
    if code not in ("TIE", "TGQ"):
        return {"status": "error", "reason": "fund must be TIE or TGQ"}
    rows = [r for r in _HOLDINGS if r["fund"] == code]
    return {
        "fund": code,
        "holdings_count": len(rows),
        "holdings": rows,
        "ucits_internal_audit": audit_fund_ucits_internal(code),
        "source": "fund_holdings.csv (30 Nov 2026 internal valuation)",
    }


_RESEARCH_TOOLS: dict[str, tuple[Any, str, dict[str, Any], list[str]]] = {
    "get_fund_holdings": (
        _tool_get_full_holdings,
        "Get all holdings of TIE or TGQ from fund_holdings.csv plus internal UCITS 5/10/40, EDP group, and sector audit.",
        {"fund": {"type": "string", "description": "TIE or TGQ"}},
        ["fund"],
    ),
    "get_fund_returns": (
        _fund_return,
        "Compute exact fund NAV return between two dates (YYYY-MM-DD) from nav_history.csv (2026-01-02 to 2026-11-30).",
        {
            "fund": {"type": "string", "description": "TIE or TGQ"},
            "start": {"type": "string", "description": "Start date YYYY-MM-DD"},
            "end": {"type": "string", "description": "End date YYYY-MM-DD"},
        },
        ["fund", "start", "end"],
    ),
    "audit_client_fees": (
        audit_client_fees,
        "List all private clients where charged_fee_pct != contracted_fee_pct with annual EUR impact (private_clients.csv).",
        {},
        [],
    ),
    "audit_staff_personal_trades": (
        audit_staff_personal_trades,
        "Check staff_personal_trades.csv against restricted_list.csv, ±7-day blackout in trade_blotter.csv, and late/missing pre-clearance.",
        {},
        [],
    ),
    "check_q3_investor_letter": (
        check_q3_investor_letter,
        "Compare Q3 2026 investor letter draft numbers against actual nav_history.csv returns.",
        {},
        [],
    ),
    "get_redemption_exposure": (
        get_redemption_exposure,
        "Get top unit-holders per fund (unitholders.csv) and any redemption/exit messages (client_messages.jsonl).",
        {},
        [],
    ),
    "get_unanswered_inbox": (
        get_unanswered_messages_ranked,
        "List top unanswered client/unit-holder messages ranked by urgency and days waiting (client_messages.jsonl).",
        {"limit": {"type": "integer", "description": "Max messages to return (default 15)"}},
        [],
    ),
    "get_client_detail": (
        _tool_get_client_detail,
        "Get one private client's profile, fee status, model sleeves, and recent messages by client_id (e.g. PC-012).",
        {"client_id": {"type": "string"}},
        ["client_id"],
    ),
    "read_analyst_note": (
        _tool_read_analyst_note,
        "Read an internal qualitative analyst note from docs/analyst_notes/*.md (e.g. edp, galp, jeronimo_martins, ctt, bcp, inditex, nos, ren, navigator, mota_engil, corticeira_amorim).",
        {"company_query": {"type": "string"}},
        ["company_query"],
    ),
    "equibles_query": (
        equibles_fetch,
        "Fetch real market data from Equibles REST API (endpoint_type: prices, profile, financials, ratios, insiders, holders).",
        {
            "endpoint_type": {
                "type": "string",
                "enum": ["prices", "profile", "financials", "ratios", "insiders", "holders"],
            },
            "equibles_id": {"type": "string", "description": "e.g. XLIS:EDP, XMAD:REP, MSFT, NVDA"},
            "start_date": {"type": "string", "description": "YYYY-MM-DD (used for prices)"},
        },
        ["endpoint_type", "equibles_id"],
    ),
}

_RESEARCH_TOOL_SPECS = [
    {
        "type": "function",
        "function": {
            "name": name,
            "description": desc,
            "parameters": {"type": "object", "properties": props, "required": req},
        },
    }
    for name, (_, desc, props, req) in _RESEARCH_TOOLS.items()
]


def ask_research_analyst(
    question: str,
    staff_name: str = "Tejo Investment Team",
    history: list[dict[str, str]] | None = None,
    model: str | None = None,
) -> dict[str, Any]:
    """Answer an internal analyst/adviser/compliance question using tools + live Equibles + citations."""
    msgs: list[dict[str, Any]] = [
        {"role": "system", "content": build_research_analyst_prompt(staff_name=staff_name)}
    ]
    if history:
        for h in history[-8:]:
            if isinstance(h, dict) and h.get("role") in ("user", "assistant"):
                msgs.append({"role": h["role"], "content": str(h.get("content", ""))[:3000]})
    msgs.append({"role": "user", "content": str(question or "").strip()[:3000]})

    tool_calls_log: list[dict[str, Any]] = []
    for _ in range(6):
        m = _call_staff_llm(msgs, tools=_RESEARCH_TOOL_SPECS, max_tokens=1200, model=model)
        tcs = m.get("tool_calls") or []
        if not tcs:
            return {
                "answer": (m.get("content") or "").strip(),
                "tool_calls": tool_calls_log,
            }
        msgs.append({"role": "assistant", "content": m.get("content") or "", "tool_calls": tcs})
        for tc in tcs:
            fn_info = tc.get("function") or {}
            name = str(fn_info.get("name") or "")
            raw_args = fn_info.get("arguments") or "{}"
            try:
                args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
            except json.JSONDecodeError:
                args = {}

            if name in _RESEARCH_TOOLS and isinstance(args, dict):
                fn = _RESEARCH_TOOLS[name][0]
                try:
                    res_obj = fn(**args)
                except TypeError as e:
                    res_obj = {"status": "error", "reason": f"bad arguments: {e}"}
            else:
                res_obj = {"status": "error", "reason": "unknown tool"}

            res_str = json.dumps(res_obj, ensure_ascii=False)
            # Keep LLM tool payload bounded so large tables don't blow context
            tool_calls_log.append({"name": name, "args": args, "result_preview": res_str[:500]})
            msgs.append({"role": "tool", "tool_call_id": tc.get("id", "call_0"), "content": res_str[:9000]})

    return {
        "answer": "Não foi possível concluir a análise dentro do limite de passos. Pode especificar a pergunta?",
        "tool_calls": tool_calls_log,
    }


# =============================================================================
# WORKFLOW 4: ANALYST NOTE REFRESHER & COMPLIANCE MEMO
# =============================================================================


def refresh_analyst_note(
    company_query: str,
    language: str = "PT",
    model: str | None = None,
) -> dict[str, Any]:
    """Refresh one of Tejo's 11 analyst notes with live Equibles data ('3 things that changed')."""
    note = _tool_read_analyst_note(company_query)
    if note.get("status") == "not_found":
        return note

    # Extract Equibles ID from note header (e.g. "(XLIS:EDP)")
    m = re.search(r"\(([A-Z]{2,5}:[A-Z0-9.-]+|[A-Z]{1,5})\)", note["content"])
    eq_id = m.group(1) if m else ""

    equibles_data: dict[str, Any] = {}
    if eq_id:
        with ThreadPoolExecutor(max_workers=3) as pool:
            f_px = pool.submit(_latest_price_from_equibles, eq_id)
            f_prof = pool.submit(equibles_fetch, "profile", eq_id)
            f_rat = pool.submit(equibles_fetch, "ratios", eq_id)
            equibles_data = {
                "latest_price": f_px.result(),
                "profile": f_prof.result(),
                "ratios": f_rat.result(),
            }

    holding_rows = [r for r in _HOLDINGS if r["equibles_id"].upper() == eq_id.upper()] if eq_id else []
    llm_msg = _call_staff_llm(
        [
            {"role": "system", "content": build_note_refresh_prompt(language=language)},
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "internal_note_file": note["file"],
                        "internal_note_content": note["content"],
                        "fund_holding_rows": holding_rows,
                        "equibles_live_data": equibles_data,
                    },
                    ensure_ascii=False,
                ),
            },
        ],
        max_tokens=1100,
        model=model,
    )
    return {
        "file": note["file"],
        "equibles_id": eq_id,
        "refreshed_note_markdown": (llm_msg.get("content") or "").strip(),
        "equibles_live_data": equibles_data,
    }


def generate_compliance_memo(
    language: str = "PT",
    compliance_snapshot: dict[str, Any] | None = None,
    model: str | None = None,
) -> dict[str, Any]:
    """Turn deterministic compliance audit findings into an executive Board/Compliance memo."""
    snap = compliance_snapshot or compute_compliance_snapshot()
    llm_msg = _call_staff_llm(
        [
            {"role": "system", "content": build_compliance_memo_prompt(language=language)},
            {"role": "user", "content": json.dumps(snap, ensure_ascii=False)[:14000]},
        ],
        max_tokens=1300,
        model=model,
    )
    return {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "memo_markdown": (llm_msg.get("content") or "").strip(),
        "audit_snapshot": snap,
    }


__all__ = [
    "equibles_fetch",
    "audit_fund_ucits_internal",
    "audit_client_fees",
    "audit_staff_personal_trades",
    "check_q3_investor_letter",
    "get_redemption_exposure",
    "compute_compliance_snapshot",
    "get_unanswered_messages_ranked",
    "triage_and_draft_message",
    "triage_inbox_batch",
    "generate_morning_briefing",
    "ask_research_analyst",
    "refresh_analyst_note",
    "generate_compliance_memo",
]
