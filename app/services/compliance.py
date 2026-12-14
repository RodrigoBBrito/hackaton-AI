"""Deterministic compliance & audit calculations for Tejo Capital.

All math is computed directly in Python from the Tejo data pack and live
Equibles prices (never delegated to an LLM). Every returned dict carries
explicit ``sources`` citing pack files and Equibles endpoints + dates.

Implements:
- UCITS 5/10/40, 10% single-issuer, 20% group (EDP + EDPR), 30% sector cap,
  and 1% min cash checks — comparing live Equibles market values against the
  stale 30 Nov 2026 internal valuation in ``fund_holdings.csv``.
- Private-client fee audit (``contracted_fee_pct`` vs ``charged_fee_pct``) +
  exact annual EUR impact + cross-reference with client fee complaints.
- Staff personal-dealing audit against ``restricted_list.csv``,
  ``trade_blotter.csv`` (±7-day blackout), pre-clearance timing, approver
  authority, and 30-day minimum holding period.
"""

from __future__ import annotations

import csv
import json
from concurrent.futures import ThreadPoolExecutor, wait as wait_futures
from datetime import date, datetime
from pathlib import Path
from typing import Any

from app.services.equibles import (
    EquiblesClient,
    _extract_price_rows,
    _infer_currency,
    default_client,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DATA_DIR = REPO_ROOT / "tejo" / "data"
INTERNAL_VALUATION_DATE = "2026-11-30"

# Issuer groups defined in investment_policy.md §1 (parent + listed subsidiary)
ISSUER_GROUPS: dict[str, set[str]] = {
    "EDP Group (EDP + EDPR)": {"EDP", "EDPR"},
}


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


def _parse_iso_date(value: str) -> date:
    return datetime.strptime(value.strip()[:10], "%Y-%m-%d").date()


# ----------------------------------------------------------------------
# 1. UCITS 5/10/40, Group Limit, Sector Cap & Cash Checks
# ----------------------------------------------------------------------
def _resolve_live_eur_price(
    row: dict[str, str],
    client: EquiblesClient,
) -> dict[str, Any]:
    """Fetch live Equibles price for a holding and convert to EUR safely.

    For EUR-listed equities (e.g. XLIS, XMAD, XPAR, XAMS, XETR), uses the
    Equibles close directly in EUR. For non-EUR equities (USD / CHF), applies
    the exact native-currency return between 30 Nov 2026 and the latest Equibles
    close to ``price_30nov_eur`` so USD/CHF prices are never misread as EUR.
    Falls back transparently to internal 30 Nov valuation if Equibles is
    unavailable.
    """
    internal_price_eur = float(row["price_30nov_eur"])
    equibles_id = (row.get("equibles_id") or "").strip()
    if not equibles_id:
        return {
            "price_eur": internal_price_eur,
            "live_used": False,
            "price_date": INTERNAL_VALUATION_DATE,
            "currency": "EUR",
            "source": "tejo/data/fund_holdings.csv (30 Nov 2026 internal valuation)",
            "note": "No equibles_id",
        }

    resp = client.get_prices(equibles_id, start_date="2026-11-20")
    if resp.get("status") != "ok":
        return {
            "price_eur": internal_price_eur,
            "live_used": False,
            "price_date": INTERNAL_VALUATION_DATE,
            "currency": _infer_currency(equibles_id),
            "source": "tejo/data/fund_holdings.csv (fallback: Equibles unavailable)",
            "note": resp.get("reason", "Equibles unavailable"),
        }

    price_rows = _extract_price_rows(resp.get("data"))
    if not price_rows:
        return {
            "price_eur": internal_price_eur,
            "live_used": False,
            "price_date": INTERNAL_VALUATION_DATE,
            "currency": _infer_currency(equibles_id),
            "source": "tejo/data/fund_holdings.csv (fallback: no Equibles price rows)",
            "note": "No price rows returned",
        }

    price_rows.sort(key=lambda r: r["date"])
    latest = price_rows[-1]
    currency = (latest.get("currency") or _infer_currency(equibles_id)).upper()

    if currency == "EUR":
        return {
            "price_eur": round(latest["close"], 4),
            "price_native": latest["close"],
            "live_used": True,
            "price_date": latest["date"],
            "currency": "EUR",
            "source": resp["source"],
            "note": "Direct EUR close from Equibles",
        }

    # Non-EUR stock (USD, CHF): scale internal 30 Nov EUR price by native return since 30 Nov
    ref_candidates = [r for r in price_rows if r["date"] <= INTERNAL_VALUATION_DATE]
    ref_row = ref_candidates[-1] if ref_candidates else price_rows[0]
    if ref_row["close"] > 0:
        native_return = latest["close"] / ref_row["close"]
        est_eur = round(internal_price_eur * native_return, 4)
        return {
            "price_eur": est_eur,
            "price_native": latest["close"],
            "ref_native_close": ref_row["close"],
            "ref_native_date": ref_row["date"],
            "live_used": True,
            "price_date": latest["date"],
            "currency": currency,
            "source": resp["source"],
            "note": (
                f"Native {currency} return ({ref_row['date']} -> {latest['date']}: "
                f"{(native_return - 1) * 100:+.2f}%) applied to 30 Nov EUR valuation"
            ),
        }

    return {
        "price_eur": internal_price_eur,
        "live_used": False,
        "price_date": INTERNAL_VALUATION_DATE,
        "currency": currency,
        "source": "tejo/data/fund_holdings.csv (fallback: invalid reference close)",
        "note": "Reference close was 0",
    }


def _evaluate_limits_on_positions(
    fund: str,
    positions: list[dict[str, Any]],
    cash_eur: float,
    valuation_label: str,
) -> dict[str, Any]:
    """Compute UCITS 10%, 5/10/40, 20% group, 30% sector, and cash compliance metrics."""
    total_nav_eur = round(cash_eur + sum(p["market_value_eur"] for p in positions), 2)
    cash_pct = round((cash_eur / total_nav_eur) * 100.0, 2) if total_nav_eur else 0.0

    enriched: list[dict[str, Any]] = []
    for p in positions:
        w = round((p["market_value_eur"] / total_nav_eur) * 100.0, 2) if total_nav_eur else 0.0
        enriched.append({**p, "weight_pct": w})
    enriched.sort(key=lambda x: x["weight_pct"], reverse=True)

    # 1. Single-issuer 10% limit
    over_10 = [p for p in enriched if p["weight_pct"] > 10.0]

    # 2. UCITS 5/10/40 rule (positions > 5%, excluding cash, sum <= 40%)
    over_5 = [p for p in enriched if p["weight_pct"] > 5.0]
    sum_over_5 = round(sum(p["weight_pct"] for p in over_5), 2)
    ucits_40_breach = sum_over_5 > 40.0

    # 3. Group limits (max 20% per issuer group)
    group_checks: list[dict[str, Any]] = []
    for group_name, tickers in ISSUER_GROUPS.items():
        members = [p for p in enriched if p["ticker"] in tickers]
        if members:
            grp_val = round(sum(p["market_value_eur"] for p in members), 2)
            grp_pct = round(sum(p["weight_pct"] for p in members), 2)
            group_checks.append(
                {
                    "group": group_name,
                    "tickers": [p["ticker"] for p in members],
                    "market_value_eur": grp_val,
                    "weight_pct": grp_pct,
                    "limit_pct": 20.0,
                    "breach": grp_pct > 20.0,
                    "headroom_pct": round(20.0 - grp_pct, 2),
                }
            )

    # 4. Sector caps (max 30% per GICS sector)
    sector_totals: dict[str, float] = {}
    for p in enriched:
        sec = p["sector"]
        sector_totals[sec] = sector_totals.get(sec, 0.0) + p["market_value_eur"]
    sectors = [
        {
            "sector": sec,
            "market_value_eur": round(val, 2),
            "weight_pct": round((val / total_nav_eur) * 100.0, 2) if total_nav_eur else 0.0,
            "limit_pct": 30.0,
            "breach": ((val / total_nav_eur) * 100.0 > 30.0) if total_nav_eur else False,
            "near_limit": ((val / total_nav_eur) * 100.0 >= 27.0) if total_nav_eur else False,
        }
        for sec, val in sector_totals.items()
    ]
    sectors.sort(key=lambda s: s["weight_pct"], reverse=True)
    sector_breaches = [s for s in sectors if s["breach"]]

    # 5. Cash minimum 1% (target 2-4%)
    cash_breach = cash_pct < 1.0

    any_breach = bool(
        over_10
        or ucits_40_breach
        or any(g["breach"] for g in group_checks)
        or sector_breaches
        or cash_breach
    )

    return {
        "fund": fund,
        "valuation": valuation_label,
        "total_nav_eur": total_nav_eur,
        "cash_eur": round(cash_eur, 2),
        "cash_pct": cash_pct,
        "cash_min_breach": cash_breach,
        "any_breach": any_breach,
        "single_issuer_10pct": {
            "limit_pct": 10.0,
            "breach": bool(over_10),
            "breaches": [
                {
                    "ticker": p["ticker"],
                    "name": p["name"],
                    "weight_pct": p["weight_pct"],
                    "excess_pct": round(p["weight_pct"] - 10.0, 2),
                    "market_value_eur": p["market_value_eur"],
                }
                for p in over_10
            ],
        },
        "ucits_5_10_40": {
            "limit_pct": 40.0,
            "count_over_5pct": len(over_5),
            "sum_over_5pct": sum_over_5,
            "breach": ucits_40_breach,
            "excess_pct": round(max(0.0, sum_over_5 - 40.0), 2),
            "positions_over_5pct": [
                {
                    "ticker": p["ticker"],
                    "name": p["name"],
                    "weight_pct": p["weight_pct"],
                    "market_value_eur": p["market_value_eur"],
                }
                for p in over_5
            ],
        },
        "group_limits": group_checks,
        "sector_caps": {
            "limit_pct": 30.0,
            "breach": bool(sector_breaches),
            "breaches": sector_breaches,
            "top_sectors": sectors[:5],
        },
        "positions": enriched,
    }


def check_fund_limits(
    fund: str | None = None,
    use_equibles: bool = True,
    client: EquiblesClient | None = None,
) -> dict[str, Any]:
    """Check UCITS 5/10/40, group (EDP+EDPR), sector (30%) and cash limits.

    Computes both the internal 30 Nov 2026 valuation from ``fund_holdings.csv``
    and (when ``use_equibles=True``) live market values from Equibles, returning
    exact deltas and full citations.
    """
    eq_client = client or default_client
    rows = _load_csv("fund_holdings.csv")
    target_funds = [fund.upper()] if fund else ["TIE", "TGQ"]

    results: dict[str, Any] = {}
    equibles_sources: list[str] = []

    # Pre-fetch live Equibles prices concurrently for top 10 holdings per fund (covers 100% of
    # UCITS 5/10/40 & >10% positions without triggering Equibles 429 bursts) with strict 8s budget.
    live_price_map: dict[tuple[str, str], dict[str, Any]] = {}
    if use_equibles:
        equity_rows: list[dict[str, str]] = []
        for f_code in target_funds:
            fund_eqs = sorted(
                [r for r in rows if r["fund"] == f_code and r["ticker"] != "CASH"],
                key=lambda r: float(r.get("weight_pct") or 0.0),
                reverse=True,
            )
            equity_rows.extend(fund_eqs[:10])
        pool = ThreadPoolExecutor(max_workers=8)
        try:
            future_to_key = {
                pool.submit(_resolve_live_eur_price, r, eq_client): (r["fund"], r["ticker"])
                for r in equity_rows
            }
            done, _ = wait_futures(future_to_key.keys(), timeout=8.0)
            for fut in done:
                key = future_to_key[fut]
                try:
                    live_price_map[key] = fut.result(timeout=0)
                except Exception:
                    pass
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

    for f_code in target_funds:
        f_rows = [r for r in rows if r["fund"] == f_code]
        if not f_rows:
            results[f_code] = {"status": "error", "reason": f"Unknown fund '{f_code}'"}
            continue

        cash_eur = 0.0
        internal_positions: list[dict[str, Any]] = []
        live_positions: list[dict[str, Any]] = []
        live_priced_count = 0
        position_deltas: list[dict[str, Any]] = []

        for r in f_rows:
            if r["ticker"] == "CASH":
                cash_eur += float(r["market_value_eur"])
                continue

            shares = float(r["shares"])
            int_price = float(r["price_30nov_eur"])
            int_val = round(float(r["market_value_eur"]), 2)

            internal_positions.append(
                {
                    "ticker": r["ticker"],
                    "equibles_id": r["equibles_id"],
                    "name": r["name"],
                    "sector": r["sector"],
                    "shares": shares,
                    "price_eur": int_price,
                    "market_value_eur": int_val,
                    "source": "tejo/data/fund_holdings.csv (30 Nov 2026)",
                }
            )

            if use_equibles:
                live = live_price_map.get((f_code, r["ticker"])) or {
                    "price_eur": int_price,
                    "live_used": False,
                    "price_date": INTERNAL_VALUATION_DATE,
                    "currency": _infer_currency((r.get("equibles_id") or "").strip()),
                    "source": "tejo/data/fund_holdings.csv (30 Nov 2026 fallback: Equibles budget)",
                    "note": "Internal 30 Nov fallback",
                }
                live_val = round(shares * live["price_eur"], 2)
                if live["live_used"]:
                    live_priced_count += 1
                    equibles_sources.append(live["source"])
                live_positions.append(
                    {
                        "ticker": r["ticker"],
                        "equibles_id": r["equibles_id"],
                        "name": r["name"],
                        "sector": r["sector"],
                        "shares": shares,
                        "price_eur": live["price_eur"],
                        "price_date": live["price_date"],
                        "live_used": live["live_used"],
                        "currency": live["currency"],
                        "fx_note": live["note"],
                        "market_value_eur": live_val,
                        "source": live["source"],
                    }
                )
                delta_eur = round(live_val - int_val, 2)
                delta_pct = round((live_val / int_val - 1.0) * 100.0, 2) if int_val else 0.0
                position_deltas.append(
                    {
                        "ticker": r["ticker"],
                        "name": r["name"],
                        "internal_value_eur": int_val,
                        "live_value_eur": live_val,
                        "delta_eur": delta_eur,
                        "delta_pct": delta_pct,
                        "live_used": live["live_used"],
                        "price_date": live["price_date"],
                    }
                )

        internal_eval = _evaluate_limits_on_positions(
            f_code, internal_positions, cash_eur, "internal_30nov_2026"
        )

        fund_report: dict[str, Any] = {
            "fund": f_code,
            "internal_valuation": internal_eval,
        }

        if use_equibles:
            live_eval = _evaluate_limits_on_positions(
                f_code, live_positions, cash_eur, "live_equibles"
            )
            nav_delta_eur = round(live_eval["total_nav_eur"] - internal_eval["total_nav_eur"], 2)
            nav_delta_pct = (
                round((live_eval["total_nav_eur"] / internal_eval["total_nav_eur"] - 1.0) * 100.0, 2)
                if internal_eval["total_nav_eur"]
                else 0.0
            )
            position_deltas.sort(key=lambda d: abs(d["delta_eur"]), reverse=True)
            fund_report["live_valuation"] = live_eval
            fund_report["comparison_vs_internal"] = {
                "internal_nav_eur": internal_eval["total_nav_eur"],
                "live_nav_eur": live_eval["total_nav_eur"],
                "nav_delta_eur": nav_delta_eur,
                "nav_delta_pct": nav_delta_pct,
                "holdings_priced_live": live_priced_count,
                "holdings_total": len(internal_positions),
                "top_movers_vs_30nov": position_deltas[:5],
            }

        results[f_code] = fund_report

    # Cross-fund EDP Group exposure (both funds combined)
    edp_rows = [r for r in rows if r["ticker"] in {"EDP", "EDPR"}]
    edp_total_eur = round(sum(float(r["market_value_eur"]) for r in edp_rows), 2)
    tie_nav = round(sum(float(r["market_value_eur"]) for r in rows if r["fund"] == "TIE"), 2)
    tgq_nav = round(sum(float(r["market_value_eur"]) for r in rows if r["fund"] == "TGQ"), 2)

    sources = [
        "tejo/data/fund_holdings.csv (internal valuation 30 Nov 2026)",
        "tejo/company/investment_policy.md (§1 UCITS 5/10/40 & §2 House limits)",
    ]
    if equibles_sources:
        sources.append(
            f"Equibles /v1/stocks/{{equibles_id}}/prices ({len(equibles_sources)} live quotes, fetched {date.today().isoformat()})"
        )

    return {
        "status": "ok",
        "as_of_internal": INTERNAL_VALUATION_DATE,
        "fetched_at": date.today().isoformat(),
        "funds": results,
        "combined_edp_group_exposure": {
            "tickers": ["EDP", "EDPR"],
            "funds_holding": sorted({r["fund"] for r in edp_rows}),
            "total_market_value_eur_30nov": edp_total_eur,
            "pct_of_tie_nav": round((edp_total_eur / tie_nav) * 100.0, 2) if tie_nav else 0.0,
            "pct_of_combined_funds_nav": (
                round((edp_total_eur / (tie_nav + tgq_nav)) * 100.0, 2)
                if (tie_nav + tgq_nav)
                else 0.0
            ),
            "group_limit_pct": 20.0,
            "breach_internal": (edp_total_eur / tie_nav * 100.0 > 20.0) if tie_nav else False,
        },
        "sources": sources,
    }


# ----------------------------------------------------------------------
# 2. Private-Client Fee Audit
# ----------------------------------------------------------------------
def audit_client_fees() -> dict[str, Any]:
    """Compare contracted_fee_pct vs charged_fee_pct across all private clients."""
    clients = _load_csv("private_clients.csv")
    messages = _load_jsonl("client_messages.jsonl")

    # Index fee complaints by client_id
    fee_keywords = ("comissão", "comissao", "fee", "fatura", "cobran", "billing")
    complaints_by_client: dict[str, list[dict[str, Any]]] = {}
    for m in messages:
        text_low = (m.get("text") or "").lower()
        if any(kw in text_low for kw in fee_keywords):
            cid = m.get("client_id", "")
            complaints_by_client.setdefault(cid, []).append(
                {
                    "msg_id": m.get("msg_id"),
                    "received_at": m.get("received_at"),
                    "replied_at": m.get("replied_at"),
                    "text": m.get("text"),
                }
            )

    exceptions: list[dict[str, Any]] = []
    total_annual_impact_eur = 0.0

    for c in clients:
        contracted = float(c["contracted_fee_pct"])
        charged = float(c["charged_fee_pct"])
        if abs(charged - contracted) > 1e-9:
            val_eur = float(c["value_eur"])
            diff_pct = round(charged - contracted, 4)
            annual_impact_eur = round((diff_pct / 100.0) * val_eur, 2)
            total_annual_impact_eur += annual_impact_eur
            client_complaints = complaints_by_client.get(c["client_id"], [])
            exceptions.append(
                {
                    "client_id": c["client_id"],
                    "name": c["name"],
                    "adviser": c["adviser"],
                    "mandate": c["mandate"],
                    "model_portfolio": c["model_portfolio"],
                    "value_eur": round(val_eur, 2),
                    "contracted_fee_pct": contracted,
                    "charged_fee_pct": charged,
                    "fee_diff_pct": diff_pct,
                    "annual_impact_eur": annual_impact_eur,
                    "direction": "overcharged" if diff_pct > 0 else "undercharged",
                    "client_complained": bool(client_complaints),
                    "unreplied_complaint": any(
                        comp.get("replied_at") is None for comp in client_complaints
                    ),
                    "complaints": client_complaints,
                }
            )

    exceptions.sort(key=lambda x: abs(x["annual_impact_eur"]), reverse=True)

    return {
        "status": "ok",
        "total_clients_checked": len(clients),
        "exceptions_count": len(exceptions),
        "total_annual_overcharge_eur": round(total_annual_impact_eur, 2),
        "exceptions": exceptions,
        "sources": [
            "tejo/data/private_clients.csv (as of 30 Nov 2026)",
            "tejo/data/client_messages.jsonl (fee complaints cross-check)",
        ],
    }


# ----------------------------------------------------------------------
# 3. Staff Personal Trades Compliance Audit
# ----------------------------------------------------------------------
def audit_staff_personal_trades() -> dict[str, Any]:
    """Audit staff_personal_trades.csv against restricted_list.csv & trade_blotter.csv.

    Checks all 5 rules in ``investment_policy.md`` (§4 & §5):
    1. Restricted list (added_on <= trade_date < removed_on)
    2. Pre-clearance before trade (preclearance_date <= trade_date)
    3. Approver authority (CIO may cover, but NEVER for restricted-list names)
    4. 7-calendar-day blackout window around any fund trade in the same security
    5. 30-calendar-day minimum holding period between BUY and SELL
    """
    staff_trades = _load_csv("staff_personal_trades.csv")
    restricted_rows = _load_csv("restricted_list.csv")
    blotter_rows = _load_csv("trade_blotter.csv")

    # Pre-parse restricted windows
    restricted_windows: list[dict[str, Any]] = []
    for r in restricted_rows:
        restricted_windows.append(
            {
                "ticker": r["ticker"],
                "name": r["name"],
                "added_on": _parse_iso_date(r["added_on"]),
                "removed_on": _parse_iso_date(r["removed_on"]) if r.get("removed_on") else None,
                "reason": r["reason"],
                "added_by": r["added_by"],
            }
        )

    # Pre-parse fund blotter by ticker
    blotter_by_ticker: dict[str, list[dict[str, Any]]] = {}
    for b in blotter_rows:
        blotter_by_ticker.setdefault(b["ticker"], []).append(
            {
                "trade_id": b["trade_id"],
                "trade_date": _parse_iso_date(b["trade_date"]),
                "fund": b["fund"],
                "side": b["side"],
                "shares": int(b["shares"]),
                "price_eur": float(b["price_eur"]),
            }
        )

    violations: list[dict[str, Any]] = []
    trades_by_emp_ticker: dict[tuple[str, str], list[dict[str, Any]]] = {}

    for t in staff_trades:
        td = _parse_iso_date(t["trade_date"])
        pd_str = (t.get("preclearance_date") or "").strip()
        pd = _parse_iso_date(pd_str) if pd_str else None
        ticker = t["ticker"]
        approver = (t.get("approved_by") or "").strip()

        trades_by_emp_ticker.setdefault((t["employee"], ticker), []).append(
            {
                "trade_id": t["trade_id"],
                "trade_date": td,
                "side": t["side"],
                "shares": int(t["shares"]),
                "price_eur": float(t["price_eur"]),
            }
        )

        breaches: list[dict[str, Any]] = []

        # Rule 1: Restricted list
        on_restricted = False
        for rw in restricted_windows:
            if rw["ticker"] != ticker:
                continue
            if td >= rw["added_on"] and (rw["removed_on"] is None or td < rw["removed_on"]):
                on_restricted = True
                breaches.append(
                    {
                        "rule": "RESTRICTED_LIST",
                        "severity": "CRITICAL",
                        "detail": (
                            f"{ticker} was restricted from {rw['added_on'].isoformat()} to "
                            f"{rw['removed_on'].isoformat() if rw['removed_on'] else 'ongoing'} "
                            f"({rw['reason']})."
                        ),
                    }
                )

        # Rule 2: Pre-clearance must be on or before trade_date
        if pd is None:
            breaches.append(
                {
                    "rule": "MISSING_PRECLEARANCE",
                    "severity": "HIGH",
                    "detail": "No preclearance_date recorded.",
                }
            )
        elif pd > td:
            breaches.append(
                {
                    "rule": "LATE_PRECLEARANCE",
                    "severity": "HIGH",
                    "detail": (
                        f"Pre-clearance date ({pd.isoformat()}) is {(pd - td).days} day(s) "
                        f"AFTER trade date ({td.isoformat()})."
                    ),
                }
            )

        # Rule 3: Approver authority
        if approver != "Ana Rita Gaspar":
            if on_restricted:
                breaches.append(
                    {
                        "rule": "UNAUTHORIZED_RESTRICTED_APPROVAL",
                        "severity": "CRITICAL",
                        "detail": (
                            f"Approved by '{approver}' while {ticker} was on the restricted list "
                            "(investment_policy.md §5: CIO may cover, but may not approve restricted-list trades)."
                        ),
                    }
                )
            else:
                breaches.append(
                    {
                        "rule": "NON_COMPLIANCE_APPROVER",
                        "severity": "LOW",
                        "detail": f"Approved by '{approver}' (covering for Compliance).",
                    }
                )

        # Rule 4: 7-calendar-day blackout window vs fund trades
        nearby_fund_trades = []
        for bt in blotter_by_ticker.get(ticker, []):
            diff_days = (bt["trade_date"] - td).days
            if abs(diff_days) <= 7:
                nearby_fund_trades.append(
                    {
                        "fund_trade_id": bt["trade_id"],
                        "fund": bt["fund"],
                        "fund_side": bt["side"],
                        "fund_trade_date": bt["trade_date"].isoformat(),
                        "days_from_staff_trade": diff_days,
                    }
                )
        if nearby_fund_trades:
            breaches.append(
                {
                    "rule": "BLACKOUT_7_DAYS",
                    "severity": "CRITICAL",
                    "detail": (
                        f"Traded within ±7 calendar days of {len(nearby_fund_trades)} fund "
                        f"trade(s) in {ticker}."
                    ),
                    "conflicting_fund_trades": nearby_fund_trades,
                }
            )

        if breaches:
            violations.append(
                {
                    "trade_id": t["trade_id"],
                    "trade_date": t["trade_date"],
                    "employee": t["employee"],
                    "role": t["role"],
                    "ticker": ticker,
                    "name": t["name"],
                    "side": t["side"],
                    "shares": int(t["shares"]),
                    "price_eur": float(t["price_eur"]),
                    "value_eur": round(float(t["value_eur"]), 2),
                    "preclearance_ref": t["preclearance_ref"],
                    "preclearance_date": t["preclearance_date"],
                    "approved_by": approver,
                    "breaches": breaches,
                }
            )

    # Rule 5: 30-day minimum holding period (BUY -> SELL within < 30 days)
    holding_period_breaches: list[dict[str, Any]] = []
    round_trip_notes: list[dict[str, Any]] = []
    for (employee, ticker), emp_trades in trades_by_emp_ticker.items():
        if len(emp_trades) < 2:
            continue
        emp_trades.sort(key=lambda x: x["trade_date"])
        for i in range(1, len(emp_trades)):
            prev, curr = emp_trades[i - 1], emp_trades[i]
            days_held = (curr["trade_date"] - prev["trade_date"]).days
            if prev["side"] == "BUY" and curr["side"] == "SELL":
                profit_eur = round((curr["price_eur"] - prev["price_eur"]) * min(prev["shares"], curr["shares"]), 2)
                note = {
                    "employee": employee,
                    "ticker": ticker,
                    "buy_trade_id": prev["trade_id"],
                    "buy_date": prev["trade_date"].isoformat(),
                    "sell_trade_id": curr["trade_id"],
                    "sell_date": curr["trade_date"].isoformat(),
                    "days_held": days_held,
                    "realized_pnl_eur": profit_eur,
                    "breach_30d_min_hold": days_held < 30,
                }
                round_trip_notes.append(note)
                if days_held < 30:
                    holding_period_breaches.append(note)

    return {
        "status": "ok",
        "total_personal_trades_checked": len(staff_trades),
        "violations_count": len(violations),
        "holding_period_breaches_count": len(holding_period_breaches),
        "violations": violations,
        "round_trip_trades": round_trip_notes,
        "sources": [
            "tejo/data/staff_personal_trades.csv",
            "tejo/data/restricted_list.csv",
            "tejo/data/trade_blotter.csv",
            "tejo/company/investment_policy.md (§4 Restricted list & §5 Personal dealing)",
        ],
    }


def run_full_compliance_audit(
    use_equibles: bool = True,
    client: EquiblesClient | None = None,
) -> dict[str, Any]:
    """Run all compliance checks in one call (UCITS/limits, fees, personal trades)."""
    return {
        "status": "ok",
        "fetched_at": date.today().isoformat(),
        "fund_limits": check_fund_limits(use_equibles=use_equibles, client=client),
        "fee_audit": audit_client_fees(),
        "personal_trades_audit": audit_staff_personal_trades(),
    }
