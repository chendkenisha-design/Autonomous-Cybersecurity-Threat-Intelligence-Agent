"""Lab-safe simulated containment action runner and Human-in-the-Loop approval service.

SECURITY GUARANTEE:
- Never executes shell commands or touches real firewalls/hosts.
- Accepts only explicitly allowlisted defensive action identifiers.
- Enforces RBAC (only `lead` or `admin` can approve or reject consequential actions).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.core.prompt_guard import validate_simulated_action_name
from app.core.security import APPROVER_ROLES, has_required_role
from app.db.models import AnalystApproval, IncidentReport, User
from app.services.audit import record_audit_log

# Strict allowlist of defensive actions permitted in simulation mode
ALLOWED_SIMULATED_ACTIONS: dict[str, str] = {
    "block_source_ip": "Simulated perimeter firewall deny rule added for source IP (24h TTL).",
    "apply_rate_limit": "Simulated HTTP/TCP rate-limiting policy applied on targeted service.",
    "enable_syn_cookies_lab": "Simulated SYN cookie flood protection enabled on lab ingress.",
    "isolate_host_lab": "Simulated endpoint moved to quarantine VLAN (network isolated).",
    "lock_target_account_lab": "Simulated account temporarily locked pending MFA verification.",
    "revoke_active_sessions_lab": "Simulated active tokens and sessions invalidated.",
    "enable_waf_rule_lab": "Simulated WAF signature block rule activated for web endpoint.",
    "dns_sinkhole_domain_lab": "Simulated suspicious C2 domain sinkholed on lab resolver.",
    "flag_ip_watchlist": "Source IP added to SOC high-priority monitoring watchlist.",
    "notify_soc_lead": "Escalation notification queued for SOC Lead review.",
    "notify_soc_analyst": "Triage alert notification logged for on-call analyst.",
    "escalate_incident_critical": "Incident escalated to Critical war-room queue.",
}


def simulate_defensive_action(action_type: str, target_identifier: str) -> dict[str, Any]:
    """Execute a safe, logged simulation of a defensive SOC action."""
    if not validate_simulated_action_name(action_type) or action_type not in ALLOWED_SIMULATED_ACTIONS:
        raise ValueError(
            f"Disallowed or unsupported action_type '{action_type}'. "
            "Only allowlisted defensive simulated actions are permitted."
        )

    safe_target = target_identifier.strip()[:200] or "unknown-target"
    return {
        "simulated": True,
        "executed_real_command": False,
        "action_type": action_type,
        "target": safe_target,
        "status": "applied_in_lab_simulation",
        "message": ALLOWED_SIMULATED_ACTIONS[action_type],
        "executed_at": datetime.now(UTC).isoformat(),
    }


def process_approval_decision(
    db: Session,
    *,
    approval_id: str,
    reviewer: User,
    decision: str,
    analyst_notes: str | None = None,
) -> AnalystApproval:
    """Process a human analyst's approve/reject decision with RBAC and audit logging."""
    if not has_required_role(reviewer.role, APPROVER_ROLES):
        raise PermissionError(
            f"Role '{reviewer.role}' is not authorized to approve containment actions. "
            f"Required: {sorted(APPROVER_ROLES)}."
        )

    if decision not in ("approved", "rejected"):
        raise ValueError("Decision must be 'approved' or 'rejected'.")

    approval = db.get(AnalystApproval, approval_id)
    if approval is None:
        raise LookupError(f"AnalystApproval '{approval_id}' not found.")
    if approval.decision != "pending":
        raise ValueError(f"Approval '{approval_id}' was already decided ({approval.decision}).")

    report = db.get(IncidentReport, approval.incident_report_id)
    approval.reviewer_id = reviewer.id
    approval.decision = decision
    approval.analyst_notes = (analyst_notes or "").strip()[:2000] or None
    approval.decided_at = datetime.now(UTC)

    if decision == "approved":
        result = simulate_defensive_action(approval.action_type, approval.target_identifier)
        approval.execution_result_json = result
        if report is not None:
            report.status = "contained_simulated"
    else:
        result = {
            "simulated": True,
            "executed_real_command": False,
            "action_type": approval.action_type,
            "target": approval.target_identifier,
            "status": "rejected_by_analyst",
            "message": "Containment action was declined by the human reviewer.",
            "executed_at": datetime.now(UTC).isoformat(),
        }
        approval.execution_result_json = result
        if report is not None:
            # Mark rejected only if no remaining pending approvals exist
            other_pending = any(
                a.id != approval.id and a.decision == "pending" for a in report.approvals
            )
            if not other_pending and report.status == "pending_approval":
                report.status = "rejected"

    record_audit_log(
        db,
        actor_user_id=reviewer.id,
        actor_agent="hitl_approval_gate",
        action=f"approval_{decision}",
        entity_type="analyst_approvals",
        entity_id=approval.id,
        outcome="success",
        details={
            "incident_report_id": approval.incident_report_id,
            "action_type": approval.action_type,
            "target": approval.target_identifier,
            "simulation_mode": True,
            "analyst_notes": approval.analyst_notes,
        },
    )
    db.commit()
    db.refresh(approval)
    return approval
