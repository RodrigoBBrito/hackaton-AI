"""AI agents package for Tejo Capital AI Desk."""

from app.agents.analyst_ai import (
    ask_research_analyst,
    audit_client_fees,
    audit_fund_ucits_internal,
    audit_staff_personal_trades,
    check_q3_investor_letter,
    compute_compliance_snapshot,
    equibles_fetch,
    generate_compliance_memo,
    generate_morning_briefing,
    get_redemption_exposure,
    get_unanswered_messages_ranked,
    refresh_analyst_note,
    triage_and_draft_message,
    triage_inbox_batch,
)
from app.agents.client_bot import handle_client_chat

__all__ = [
    "handle_client_chat",
    "equibles_fetch",
    "audit_fund_ucits_internal",
    "audit_client_fees",
    "audit_staff_personal_trades",
    "check_q3_investor_letter",
    "compute_compliance_snapshot",
    "get_unanswered_messages_ranked",
    "triage_and_draft_message",
    "triage_inbox_batch",
    "generate_morning_briefing",
    "ask_research_analyst",
    "refresh_analyst_note",
    "generate_compliance_memo",
]
