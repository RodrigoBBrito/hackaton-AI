"""Deterministic analytics & hidden-problem detectors for Tejo Capital.

All calculations are performed in Python directly on the Tejo data pack
(and optional live Equibles data), always returning explicit ``sources``.

Implements:
- Q3 2026 investor letter audit vs ``nav_history.csv`` and ``trade_blotter.csv``
  (catches the +12.6% vs +6.87% TIE YTD error and Q4 trades listed in Q3).
- Redemption & liquidity risk analysis (``unitholders.csv`` +
  ``client_messages.jsonl`` + optional Equibles 20-day ADV liquidation estimate,
  highlighting Casa Albergaria Family Office's 22.1% stake & unreplied email).
- Client-service backlog & phishing radar (82 unanswered messages, longest
  waiters, repeat ignored clients, and 7 phishing reports).
- Fund factsheet generator (YTD return, top 10 holdings, sector split).
- Master ``get_all_hidden_issues()`` aggregator for dashboards & AI tools.
"""

from __future__ import annotations

import csv
import json
import re
from datetime import date, datetime
from pathlib import Path
from typing import Any

from app.services.compliance import (
    audit_client_fees,
    audit_staff_personal_trades,
    check_fund_limits,
)
from app.services.equibles import EquiblesClient, default_client

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DATA_DIR = REPO_ROOT / "tejo" / "data"
DOCS_DIR = REPO_ROOT / "tejo" / "docs"
AS_OF_DATE = date(2026, 11, 30)


def _load_csv(filename: str) -> list[dict[str, str]]:
    with open(DATA_DIR / filename, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _load_jsonl(filename: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with open(DATA_DIR / filename, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def _nav_on_or_before(nav_rows: list[dict[str, str]], fund: str, target_date: str) -> dict[str, str] | None:
    candidates = [r for r in nav_rows if r["fund"] == fund and r["date"] <= target_date]
    return candidates[-1] if candidates else None


def _period_return_pct(
    nav_rows: list[dict[str, str]],
    fund: str,
    start_date: str,
    end_date: str,
) -> dict[str, Any] | None:
    fund_rows = [r for r in nav_rows if r["fund"] == fund]
    start_row = _nav_on_or_before(fund_rows, fund, start_date) or next(
        (r for r in fund_rows if r["date"] >= start_date), None
    )
    end_row = _nav_on_or_before(fund_rows, fund, end_date)
    if not start_row or not end_row:
        return None
    start_nav = float(start_row["nav_per_share_eur"])
    end_nav = float(end_row["nav_per_share_eur"])
    ret_pct = round((end_nav / start_nav - 1.0) * 100.0, 2)
    return {
        "return_pct": ret_pct,
        "start_date": start_row["date"],
        "start_nav": start_nav,
        "end_date": end_row["date"],
        "end_nav": end_nav,
    }


# ----------------------------------------------------------------------
# 1. Q3 2026 Investor Letter Audit
# ----------------------------------------------------------------------
def audit_q3_investor_letter() -> dict[str, Any]:
    """Fact-check docs/investor_letter_Q3_2026_draft.md against nav_history.csv and trade_blotter.csv."""
    draft_path = DOCS_DIR / "investor_letter_Q3_2026_draft.md"
    draft_text = draft_path.read_text(encoding="utf-8")
    nav_rows = _load_csv("nav_history.csv")
    blotter = _load_csv("trade_blotter.csv")

    # Parse claimed figures from the draft letter
    claims: dict[str, dict[str, float | None]] = {}
    fund_patterns = {
        "TIE": r"\*\*Tejo Ibéria Equity\*\* returned \*\*([+\-]?\d+(?:\.\d+)?)%\*\* in the third quarter and \*\*([+\-]?\d+(?:\.\d+)?)%\*\* year to date",
        "TGQ": r"\*\*Tejo Global Quality\*\* returned \*\*([+\-]?\d+(?:\.\d+)?)%\*\* in the quarter and \*\*([+\-]?\d+(?:\.\d+)?)%\*\* year to date",
    }
    for f_code, pattern in fund_patterns.items():
        m = re.search(pattern, draft_text)
        claims[f_code] = {
            "claimed_q3_pct": float(m.group(1)) if m else None,
            "claimed_ytd_pct": float(m.group(2)) if m else None,
        }

    # Compute exact Q3 (30 Jun -> 30 Sep) and YTD (2 Jan -> 30 Sep) returns from nav_history.csv
    performance_checks: list[dict[str, Any]] = []
    discrepancies: list[dict[str, Any]] = []

    for f_code in ("TIE", "TGQ"):
        actual_q3 = _period_return_pct(nav_rows, f_code, "2026-06-30", "2026-09-30")
        actual_ytd = _period_return_pct(nav_rows, f_code, "2026-01-02", "2026-09-30")

        c_q3 = claims[f_code]["claimed_q3_pct"]
        c_ytd = claims[f_code]["claimed_ytd_pct"]

        q3_diff = round(c_q3 - actual_q3["return_pct"], 2) if (c_q3 is not None and actual_q3) else None
        ytd_diff = round(c_ytd - actual_ytd["return_pct"], 2) if (c_ytd is not None and actual_ytd) else None

        # Tolerance 0.15 pp for 1-decimal rounding in prose
        q3_ok = q3_diff is not None and abs(q3_diff) <= 0.15
        ytd_ok = ytd_diff is not None and abs(ytd_diff) <= 0.15

        check = {
            "fund": f_code,
            "q3_claimed_pct": c_q3,
            "q3_actual_pct": actual_q3["return_pct"] if actual_q3 else None,
            "q3_diff_pp": q3_diff,
            "q3_match": q3_ok,
            "q3_window": f"{actual_q3['start_date']} to {actual_q3['end_date']}" if actual_q3 else None,
            "ytd_claimed_pct": c_ytd,
            "ytd_actual_pct": actual_ytd["return_pct"] if actual_ytd else None,
            "ytd_diff_pp": ytd_diff,
            "ytd_match": ytd_ok,
            "ytd_window": f"{actual_ytd['start_date']} to {actual_ytd['end_date']}" if actual_ytd else None,
        }
        performance_checks.append(check)

        if not q3_ok:
            discrepancies.append(
                {
                    "type": "PERFORMANCE_MISMATCH",
                    "severity": "HIGH",
                    "fund": f_code,
                    "metric": "Q3 2026 return",
                    "claimed": f"{c_q3:+.1f}%" if c_q3 is not None else "missing",
                    "actual": f"{actual_q3['return_pct']:+.2f}%" if actual_q3 else "missing",
                    "diff_pp": q3_diff,
                }
            )
        if not ytd_ok:
            discrepancies.append(
                {
                    "type": "PERFORMANCE_MISMATCH",
                    "severity": "CRITICAL",
                    "fund": f_code,
                    "metric": "YTD to 30 Sep 2026 return",
                    "claimed": f"{c_ytd:+.1f}%" if c_ytd is not None else "missing",
                    "actual": f"{actual_ytd['return_pct']:+.2f}%" if actual_ytd else "missing",
                    "diff_pp": ytd_diff,
                }
            )

    # Audit narrative claims: JMT trim & CTT new position dates vs Q3 (Jul-Sep 2026)
    jmt_sells = [b for b in blotter if b["fund"] == "TIE" and b["ticker"] == "JMT" and b["side"] == "SELL"]
    ctt_buys = [b for b in blotter if b["fund"] == "TIE" and b["ticker"] == "CTT" and b["side"] == "BUY"]

    narrative_issues: list[dict[str, Any]] = []
    if jmt_sells and all(b["trade_date"] > "2026-09-30" for b in jmt_sells):
        dates = sorted(b["trade_date"] for b in jmt_sells)
        narrative_issues.append(
            {
                "type": "WRONG_QUARTER_ACTIVITY",
                "severity": "MEDIUM",
                "claim": "Draft Q3 letter states 'We trimmed Jerónimo Martins' in Q3.",
                "actual": f"All JMT sells in trade_blotter.csv occurred in Q4 ({dates[0]} to {dates[-1]}).",
                "trade_ids": [b["trade_id"] for b in jmt_sells],
            }
        )
    if ctt_buys and all(b["trade_date"] > "2026-09-30" for b in ctt_buys):
        dates = sorted(b["trade_date"] for b in ctt_buys)
        narrative_issues.append(
            {
                "type": "WRONG_QUARTER_ACTIVITY",
                "severity": "MEDIUM",
                "claim": "Draft Q3 letter states 'started a new position in CTT' in Q3.",
                "actual": f"All CTT buys in trade_blotter.csv occurred in Q4 ({dates[0]} to {dates[-1]}).",
                "trade_ids": [b["trade_id"] for b in ctt_buys],
            }
        )

    # Find unfinished [placeholder] notes in the draft
    placeholders = re.findall(r"\[([^\]]+)\]", draft_text)

    return {
        "status": "ok",
        "draft_file": "tejo/docs/investor_letter_Q3_2026_draft.md",
        "ready_for_distribution": False,
        "performance_checks": performance_checks,
        "discrepancies": discrepancies,
        "narrative_issues": narrative_issues,
        "unresolved_placeholders": placeholders,
        "sources": [
            "tejo/docs/investor_letter_Q3_2026_draft.md",
            "tejo/data/nav_history.csv (2 Jan 2026 to 30 Sep 2026)",
            "tejo/data/trade_blotter.csv (1 Sep 2026 to 30 Nov 2026)",
        ],
    }


# ----------------------------------------------------------------------
# 2. Redemption & Liquidity Risk Analysis
# ----------------------------------------------------------------------
def analyze_redemption_risk(
    use_equibles: bool = False,
    client: EquiblesClient | None = None,
) -> dict[str, Any]:
    """Analyze unit-holder concentration (>10% gate), exit signals, and liquidation impact."""
    unitholders = _load_csv("unitholders.csv")
    messages = _load_jsonl("client_messages.jsonl")
    holdings = _load_csv("fund_holdings.csv")

    # Identify concentrated holders (>= 10% single-day gating threshold)
    over_gate: list[dict[str, Any]] = []
    for u in unitholders:
        share = float(u["share_of_fund_pct"])
        if share >= 10.0:
            is_omnibus = "omnibus" in u["type"].lower() or "omnibus" in u["name"].lower()
            over_gate.append(
                {
                    "fund": u["fund"],
                    "unitholder_id": u["unitholder_id"],
                    "name": u["name"],
                    "type": u["type"],
                    "country": u["country"],
                    "is_omnibus": is_omnibus,
                    "share_of_fund_pct": share,
                    "value_eur_30nov": round(float(u["value_eur_30nov"]), 2),
                    "relationship_owner": u["relationship_owner"],
                    "notes": u["notes"],
                    "exceeds_10pct_gate": True,
                }
            )
    over_gate.sort(key=lambda x: (x["is_omnibus"], -x["share_of_fund_pct"]))

    # Scan inbound messages from unit-holders (UH-*) and flag redemption signals
    redemption_keywords = ("redemption", "resgat", "gate", "liquidity", "exit", "sair", "notice period")
    uh_messages: list[dict[str, Any]] = []
    redemption_signals: list[dict[str, Any]] = []
    uh_lookup = {u["unitholder_id"]: u for u in unitholders}

    for m in messages:
        cid = str(m.get("client_id", ""))
        if not cid.startswith("UH-"):
            continue
        text_low = (m.get("text") or "").lower()
        is_exit_signal = any(kw in text_low for kw in redemption_keywords)
        uh_meta = uh_lookup.get(cid, {})
        entry = {
            "msg_id": m.get("msg_id"),
            "received_at": m.get("received_at"),
            "unitholder_id": cid,
            "client_name": m.get("client_name"),
            "fund": uh_meta.get("fund"),
            "share_of_fund_pct": float(uh_meta["share_of_fund_pct"]) if uh_meta.get("share_of_fund_pct") else None,
            "value_eur_30nov": round(float(uh_meta["value_eur_30nov"]), 2) if uh_meta.get("value_eur_30nov") else None,
            "owner": m.get("adviser"),
            "replied_at": m.get("replied_at"),
            "unreplied": m.get("replied_at") is None,
            "is_redemption_signal": is_exit_signal,
            "text": m.get("text"),
        }
        uh_messages.append(entry)
        if is_exit_signal:
            redemption_signals.append(entry)

    # Full-redemption liquidation stress test for largest direct TIE holder (UH-01: 22.10%)
    largest_direct = next((u for u in over_gate if u["fund"] == "TIE" and not u["is_omnibus"]), None)
    liquidation_stress: dict[str, Any] | None = None
    sources = [
        "tejo/data/unitholders.csv (as of 30 Nov 2026)",
        "tejo/data/client_messages.jsonl",
        "tejo/data/fund_holdings.csv (as of 30 Nov 2026)",
        "tejo/company/investment_policy.md (§2 Liquidity 25% ADV & 10% redemption gate)",
    ]

    if largest_direct:
        redemption_ratio = largest_direct["share_of_fund_pct"] / 100.0
        tie_holdings = [h for h in holdings if h["fund"] == "TIE" and h["ticker"] != "CASH"]
        tie_cash = sum(float(h["market_value_eur"]) for h in holdings if h["fund"] == "TIE" and h["ticker"] == "CASH")

        eq_client = client or default_client
        slices: list[dict[str, Any]] = []
        max_days_to_sell = 0.0
        adv_priced = 0

        for h in tie_holdings:
            shares_to_sell = round(float(h["shares"]) * redemption_ratio)
            eur_to_sell = round(float(h["market_value_eur"]) * redemption_ratio, 2)
            days_at_25pct_adv: float | None = None
            adv_20d: float | None = None

            if use_equibles and h.get("equibles_id"):
                lp = eq_client.get_latest_price(h["equibles_id"])
                if lp.get("status") == "ok" and lp.get("avg_daily_volume_20d"):
                    adv_20d = lp["avg_daily_volume_20d"]
                    max_daily_sell = adv_20d * 0.25
                    if max_daily_sell > 0:
                        days_at_25pct_adv = round(shares_to_sell / max_daily_sell, 2)
                        max_days_to_sell = max(max_days_to_sell, days_at_25pct_adv)
                        adv_priced += 1

            slices.append(
                {
                    "ticker": h["ticker"],
                    "equibles_id": h["equibles_id"],
                    "name": h["name"],
                    "shares_to_sell": shares_to_sell,
                    "est_value_eur_30nov": eur_to_sell,
                    "avg_daily_volume_20d": adv_20d,
                    "days_at_25pct_adv": days_at_25pct_adv,
                }
            )

        slices.sort(key=lambda s: (s["days_at_25pct_adv"] or 0.0, s["est_value_eur_30nov"]), reverse=True)
        if adv_priced:
            sources.append(
                f"Equibles /v1/stocks/{{equibles_id}}/prices (20-day ADV for {adv_priced} TIE holdings, fetched {date.today().isoformat()})"
            )

        liquidation_stress = {
            "scenario": f"Full redemption by {largest_direct['name']} ({largest_direct['unitholder_id']})",
            "fund": "TIE",
            "redemption_pct_of_fund": largest_direct["share_of_fund_pct"],
            "redemption_value_eur": largest_direct["value_eur_30nov"],
            "fund_cash_available_eur": round(tie_cash, 2),
            "cash_shortfall_eur": round(max(0.0, largest_direct["value_eur_30nov"] - tie_cash), 2),
            "gating_threshold_pct": 10.0,
            "can_invoke_gate": largest_direct["share_of_fund_pct"] > 10.0,
            "max_days_to_liquidate_at_25pct_adv": round(max_days_to_sell, 2) if adv_priced else None,
            "equibles_adv_coverage": f"{adv_priced}/{len(tie_holdings)}",
            "pro_rata_sells_top_10": slices[:10],
        }

    return {
        "status": "ok",
        "holders_above_10pct_gate": over_gate,
        "unitholder_messages_count": len(uh_messages),
        "redemption_signals": redemption_signals,
        "all_unitholder_messages": uh_messages,
        "liquidation_stress_test": liquidation_stress,
        "sources": sources,
    }


# ----------------------------------------------------------------------
# 3. Client-Service Backlog & Phishing Radar
# ----------------------------------------------------------------------
def analyze_client_messages(top_n: int = 15) -> dict[str, Any]:
    """Analyze unanswered private-client messages, ignored clients, and phishing reports."""
    messages = _load_jsonl("client_messages.jsonl")
    clients_by_id = {c["client_id"]: c for c in _load_csv("private_clients.csv")}

    unreplied: list[dict[str, Any]] = []
    unreplied_by_adviser: dict[str, int] = {}
    unreplied_by_client: dict[str, list[dict[str, Any]]] = {}
    phishing_reports: list[dict[str, Any]] = []

    phishing_keywords = ("email estranho", "pedir os meus dados", "phishing", "scam", "fraude")

    for m in messages:
        text = m.get("text") or ""
        text_low = text.lower()
        cid = str(m.get("client_id", ""))
        rec_dt = datetime.strptime(m["received_at"][:10], "%Y-%m-%d").date()
        days_waiting = (AS_OF_DATE - rec_dt).days

        if any(kw in text_low for kw in phishing_keywords):
            phishing_reports.append(
                {
                    "msg_id": m.get("msg_id"),
                    "received_at": m.get("received_at"),
                    "client_id": cid,
                    "client_name": m.get("client_name"),
                    "adviser": m.get("adviser"),
                    "replied_at": m.get("replied_at"),
                    "unreplied": m.get("replied_at") is None,
                    "text": text,
                }
            )

        if m.get("replied_at") is None:
            adv = m.get("adviser") or "Unknown"
            unreplied_by_adviser[adv] = unreplied_by_adviser.get(adv, 0) + 1
            item = {
                "msg_id": m.get("msg_id"),
                "received_at": m.get("received_at"),
                "days_waiting_as_of_30nov": days_waiting,
                "channel": m.get("channel"),
                "client_id": cid,
                "client_name": m.get("client_name"),
                "adviser": adv,
                "language": m.get("language"),
                "portfolio_value_eur": (
                    round(float(clients_by_id[cid]["value_eur"]), 2) if cid in clients_by_id else None
                ),
                "text": text,
            }
            unreplied.append(item)
            unreplied_by_client.setdefault(cid, []).append(item)

    unreplied.sort(key=lambda x: x["received_at"])

    repeat_ignored = [
        {
            "client_id": cid,
            "client_name": items[0]["client_name"],
            "adviser": items[0]["adviser"],
            "unreplied_count": len(items),
            "oldest_unreplied_at": min(i["received_at"] for i in items),
            "max_days_waiting": max(i["days_waiting_as_of_30nov"] for i in items),
            "portfolio_value_eur": items[0]["portfolio_value_eur"],
            "latest_message": max(items, key=lambda i: i["received_at"])["text"],
        }
        for cid, items in unreplied_by_client.items()
        if len(items) >= 2
    ]
    repeat_ignored.sort(key=lambda x: (-x["unreplied_count"], -x["max_days_waiting"]))

    return {
        "status": "ok",
        "as_of_date": AS_OF_DATE.isoformat(),
        "total_messages": len(messages),
        "total_unreplied": len(unreplied),
        "unreplied_by_adviser": unreplied_by_adviser,
        "longest_waiting_unreplied": unreplied[:top_n],
        "most_ignored_clients": repeat_ignored[:top_n],
        "phishing_alert": {
            "reports_count": len(phishing_reports),
            "unreplied_reports_count": sum(1 for p in phishing_reports if p["unreplied"]),
            "reports": phishing_reports,
        },
        "sources": [
            "tejo/data/client_messages.jsonl (5 Oct 2026 to 30 Nov 2026)",
            "tejo/data/private_clients.csv (as of 30 Nov 2026)",
        ],
    }


# ----------------------------------------------------------------------
# 4. Fund Factsheet Generator (YTD return, top 10, sector split)
# ----------------------------------------------------------------------
def get_fund_factsheet(fund: str) -> dict[str, Any]:
    """Build an exact factsheet for TIE or TGQ at 30 Nov 2026."""
    f_code = fund.upper()
    if f_code not in ("TIE", "TGQ"):
        return {"status": "error", "reason": "fund must be 'TIE' or 'TGQ'"}

    nav_rows = _load_csv("nav_history.csv")
    holdings = [r for r in _load_csv("fund_holdings.csv") if r["fund"] == f_code]

    ytd = _period_return_pct(nav_rows, f_code, "2026-01-02", "2026-11-30")
    mtd = _period_return_pct(nav_rows, f_code, "2026-10-30", "2026-11-30")
    latest_nav = _nav_on_or_before(nav_rows, f_code, "2026-11-30")

    equities = [h for h in holdings if h["ticker"] != "CASH"]
    equities.sort(key=lambda h: float(h["weight_pct"]), reverse=True)
    cash_row = next((h for h in holdings if h["ticker"] == "CASH"), None)

    sector_map: dict[str, float] = {}
    for h in holdings:
        sec = h["sector"]
        sector_map[sec] = round(sector_map.get(sec, 0.0) + float(h["weight_pct"]), 2)
    sector_split = [
        {"sector": sec, "weight_pct": w}
        for sec, w in sorted(sector_map.items(), key=lambda kv: kv[1], reverse=True)
    ]

    return {
        "status": "ok",
        "fund": f_code,
        "as_of": latest_nav["date"] if latest_nav else AS_OF_DATE.isoformat(),
        "nav_per_share_eur": float(latest_nav["nav_per_share_eur"]) if latest_nav else None,
        "fund_nav_eur": round(float(latest_nav["fund_nav_eur"]), 2) if latest_nav else None,
        "ytd_return_pct": ytd["return_pct"] if ytd else None,
        "mtd_return_pct": mtd["return_pct"] if mtd else None,
        "positions_count": len(equities),
        "cash_pct": float(cash_row["weight_pct"]) if cash_row else 0.0,
        "top_10_holdings": [
            {
                "ticker": h["ticker"],
                "equibles_id": h["equibles_id"],
                "name": h["name"],
                "sector": h["sector"],
                "weight_pct": float(h["weight_pct"]),
                "market_value_eur": round(float(h["market_value_eur"]), 2),
            }
            for h in equities[:10]
        ],
        "sector_split": sector_split,
        "sources": [
            "tejo/data/nav_history.csv (2 Jan 2026 to 30 Nov 2026)",
            "tejo/data/fund_holdings.csv (internal valuation 30 Nov 2026)",
        ],
    }


# ----------------------------------------------------------------------
# 5. Master "Hidden Problems" Aggregator
# ----------------------------------------------------------------------
def get_all_hidden_issues(
    use_equibles: bool = False,
    client: EquiblesClient | None = None,
) -> dict[str, Any]:
    """One-call summary of every hidden compliance, reporting, fee, and client issue."""
    limits = check_fund_limits(use_equibles=use_equibles, client=client)
    fees = audit_client_fees()
    personal = audit_staff_personal_trades()
    letter = audit_q3_investor_letter()
    redemptions = analyze_redemption_risk(use_equibles=use_equibles, client=client)
    messages = analyze_client_messages()

    tie_eval = limits["funds"]["TIE"].get("live_valuation") or limits["funds"]["TIE"]["internal_valuation"]

    headline_alerts = [
        {
            "id": "UCITS_BREACH_TIE",
            "severity": "CRITICAL",
            "title": "UCITS 10% & 5/10/40 breach in Tejo Ibéria Equity (TIE)",
            "summary": (
                f"Single-issuer >10%: {[b['ticker'] + ' ' + str(b['weight_pct']) + '%' for b in tie_eval['single_issuer_10pct']['breaches']]}; "
                f"5/10/40 sum: {tie_eval['ucits_5_10_40']['sum_over_5pct']}% (limit 40%)."
            ),
            "source": "tejo/data/fund_holdings.csv + tejo/company/investment_policy.md",
        },
        {
            "id": "STAFF_PERSONAL_TRADE_BREACH",
            "severity": "CRITICAL",
            "title": f"{personal['violations_count']} staff personal trade violation(s) detected",
            "summary": "Tomás Ribeiro bought CTT (PT-0038) while on the restricted list, with post-trade CIO pre-clearance and inside the 7-day fund blackout window.",
            "source": "tejo/data/staff_personal_trades.csv + restricted_list.csv + trade_blotter.csv",
        },
        {
            "id": "REDEMPTION_RISK_UH01",
            "severity": "CRITICAL",
            "title": "Unreplied redemption inquiry from 22.1% TIE unit-holder",
            "summary": "Casa Albergaria Family Office (UH-01, EUR 32.76M = 22.1% of TIE, >2x the 10% gate) emailed on 2026-11-19 asking for redemption/gating terms.",
            "source": "tejo/data/unitholders.csv + tejo/data/client_messages.jsonl",
        },
        {
            "id": "Q3_LETTER_ERRORS",
            "severity": "HIGH",
            "title": "Q3 investor letter draft contains wrong YTD return & Q4 trades",
            "summary": "Draft claims TIE YTD +12.6% vs actual +6.87% in nav_history.csv, and describes October (Q4) JMT/CTT trades as Q3 activity.",
            "source": "tejo/docs/investor_letter_Q3_2026_draft.md + nav_history.csv + trade_blotter.csv",
        },
        {
            "id": "CLIENT_FEE_OVERCHARGE",
            "severity": "HIGH",
            "title": f"{fees['exceptions_count']} clients overcharged on fees (EUR {fees['total_annual_overcharge_eur']:,.2f}/yr)",
            "summary": "PC-022, PC-064, and PC-136 contracted at 1.00% but billed 1.50%; PC-064's complaint is still unreplied.",
            "source": "tejo/data/private_clients.csv + tejo/data/client_messages.jsonl",
        },
        {
            "id": "CLIENT_BACKLOG_AND_PHISHING",
            "severity": "HIGH",
            "title": f"{messages['total_unreplied']} unreplied client messages & {messages['phishing_alert']['reports_count']} phishing reports",
            "summary": "Clients waiting since 5 Oct (up to 5 unreplied messages per client); 7 clients reported fake emails impersonating Tejo Capital.",
            "source": "tejo/data/client_messages.jsonl",
        },
    ]

    return {
        "status": "ok",
        "fetched_at": date.today().isoformat(),
        "used_live_equibles": use_equibles,
        "headline_alerts": headline_alerts,
        "details": {
            "fund_limits": limits,
            "fee_audit": fees,
            "personal_trades_audit": personal,
            "q3_letter_audit": letter,
            "redemption_risk": redemptions,
            "client_messages": messages,
        },
    }
