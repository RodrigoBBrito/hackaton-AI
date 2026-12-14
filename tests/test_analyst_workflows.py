"""End-to-end test for internal Staff Workbench workflows in app/agents/analyst_ai.py.

Run offline deterministic checks:
    python tests/test_analyst_workflows.py

Run live LLM + Equibles checks:
    python tests/test_analyst_workflows.py --live
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.agents import analyst_ai as a  # noqa: E402


def run_offline_checks() -> None:
    print("=== Running Offline Staff Analytics Checks ===")
    # Security isolation check: analyst_ai must never open planned_trades_tomorrow.csv or reference flags
    src = (ROOT / "app" / "agents" / "analyst_ai.py").read_text(encoding="utf-8")
    assert '_load_csv("planned_trades_tomorrow.csv")' not in src
    assert "FLAG_A" not in src.split('"""', 2)[-1]
    assert "FLAG_B" not in src.split('"""', 2)[-1]
    assert "FLAG_C" not in src.split('"""', 2)[-1]

    snap = a.compute_compliance_snapshot()
    assert snap["ucits_tie_internal"]["ucits_5_10_40"]["breach"] is True
    assert snap["fee_audit"]["exceptions_count"] == 3
    assert snap["staff_personal_trades_audit"]["flagged_trades_count"] >= 1
    assert snap["q3_letter_audit"]["verified_nav_returns_to_30sep"]["TIE_YTD_to_30Sep2026"]["return_pct"] == 6.87
    ranked = a.get_unanswered_messages_ranked(5)
    assert ranked[0]["msg_id"] == "M-0328" and ranked[0]["client_id"] == "UH-01"
    print("  [PASS] All deterministic compliance, Q3 letter, fee, staff-trade, and inbox checks passed!")


def run_live_checks() -> None:
    print("\n=== Running LIVE Staff AI Workflows (LLM + Equibles) ===")

    # 1. Inbox triage + draft reply on #1 urgent message (M-0328, Albergaria Family Office)
    triage = a.triage_and_draft_message("M-0328")
    assert triage.get("priority") == "CRITICAL", f"Expected CRITICAL for M-0328, got {triage}"
    assert triage.get("draft_reply"), f"Missing draft_reply in {triage}"
    print(f"  [PASS] Inbox Triage M-0328 -> priority={triage['priority']} | category={triage.get('category')} | escalate={triage.get('escalation_to')}")
    print(f"         Draft preview: {triage['draft_reply'][:150]!r}")

    # 2. Morning Briefing with live Equibles prices
    brief = a.generate_morning_briefing(language="PT")
    assert len(brief["movers"]) >= 5, f"Expected Equibles movers, got {len(brief['movers'])}"
    assert "Equibles" in brief["briefing_markdown"] or "equibles" in brief["briefing_markdown"].lower()
    print(f"  [PASS] Morning Briefing -> {len(brief['movers'])} live Equibles movers | {len(brief['briefing_markdown'])} chars")
    print(f"         Briefing preview: {brief['briefing_markdown'][:180]!r}")

    # 3. Research Analyst Q&A (benchmark question #11 & #12)
    qa = a.ask_research_analyst(
        "Verifica se algum colaborador negociou títulos na lista restrita ou em janela de blackout, e diz-me se a carta Q3 tem algum número errado face ao nav_history.csv."
    )
    tool_names = [t["name"] for t in qa["tool_calls"]]
    assert "audit_staff_personal_trades" in tool_names and "check_q3_investor_letter" in tool_names
    assert "Tomás Ribeiro" in qa["answer"] and "6.87" in qa["answer"].replace(",", ".")
    print(f"  [PASS] Research Analyst Q&A -> tools={tool_names}")
    print(f"         Answer preview: {qa['answer'][:180]!r}")


if __name__ == "__main__":
    run_offline_checks()
    if "--live" in sys.argv:
        run_live_checks()
    print("\nALL ANALYST WORKFLOW TESTS PASSED!")
