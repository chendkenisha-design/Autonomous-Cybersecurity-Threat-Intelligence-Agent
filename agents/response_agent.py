"""Agent 6: Incident Response & Reporting Agent (reports, safe mitigations, HITL approvals, audit)."""

from __future__ import annotations

import time
from typing import Any

from sqlalchemy.orm import Session

from app.agents.state import SOCState
from app.core.config import settings
from app.db.models import AnalystApproval, IncidentReport
from app.services.audit import record_audit_log
from app.services.simulator import ALLOWED_SIMULATED_ACTIONS
from app.services.telemetry import record_agent_trace

# Playbook-aligned allowlisted simulated mitigation steps per attack category
_PLAYBOOK_ACTIONS: dict[str, list[tuple[str, bool]]] = {
    "DDoS": [
        ("apply_rate_limit", False),
        ("enable_syn_cookies_lab", False),
        ("block_source_ip", True),
        ("notify_soc_lead", False),
    ],
    "DoS": [
        ("apply_rate_limit", False),
        ("block_source_ip", True),
        ("notify_soc_lead", False),
    ],
    "PortScan": [
        ("flag_ip_watchlist", False),
        ("block_source_ip", True),
        ("notify_soc_analyst", False),
    ],
    "BruteForce": [
        ("block_source_ip", True),
        ("lock_target_account_lab", True),
        ("revoke_active_sessions_lab", True),
        ("notify_soc_lead", False),
    ],
    "WebAttack": [
        ("enable_waf_rule_lab", True),
        ("block_source_ip", True),
        ("notify_soc_lead", False),
    ],
    "Bot": [
        ("isolate_host_lab", True),
        ("dns_sinkhole_domain_lab", True),
        ("notify_soc_lead", False),
    ],
    "Infiltration": [
        ("isolate_host_lab", True),
        ("revoke_active_sessions_lab", True),
        ("escalate_incident_critical", False),
    ],
    "Heartbleed": [
        ("isolate_host_lab", True),
        ("revoke_active_sessions_lab", True),
        ("escalate_incident_critical", False),
    ],
}


def run_response_agent(state: SOCState, db: Session) -> SOCState:
    """Generate incident report, safe simulated mitigations, pending approvals, and audit log."""
    start = time.perf_counter()
    norm = state["normalized_event"]
    det = state["detection"]
    risk = state["risk"]
    citations = state.get("rag_citations") or []
    verified_evidence = state.get("verified_evidence") or []
    ai_hypotheses = state.get("ai_hypotheses") or []

    label = str(det["predicted_label"])
    risk_level = str(risk["risk_level"])
    risk_score = float(risk["risk_score"])
    target_ip = str(norm.get("src_ip") or f"port:{norm.get('dst_port') or 'unknown'}")

    # Select defensive actions strictly from allowlist
    planned = _PLAYBOOK_ACTIONS.get(
        label,
        [("flag_ip_watchlist", False), ("notify_soc_analyst", False)]
        if risk_level in ("Medium", "High", "Critical")
        else [],
    )

    mitigation_steps: list[dict[str, Any]] = []
    requires_human_approval = risk_level in ("High", "Critical") or state.get(
        "prompt_injection_flagged", False
    )

    for idx, (action_type, consequential) in enumerate(planned, start=1):
        if action_type not in ALLOWED_SIMULATED_ACTIONS:
            continue
        mitigation_steps.append(
            {
                "step": idx,
                "action_type": action_type,
                "target": target_ip,
                "description": ALLOWED_SIMULATED_ACTIONS[action_type],
                "requires_approval": bool(consequential or requires_human_approval),
                "simulated": True,
            }
        )

    title = (
        f"[{risk_level}] {label} Incident - {target_ip}"
        if det["is_malicious"] or risk_level != "Low"
        else f"[Low] Routine Benign Flow - {target_ip}"
    )

    exec_summary = (
        f"ML ensemble detected '{label}' (confidence={det['confidence']:.2f}, "
        f"anomaly={det['anomaly_score']:.2f}). Risk scored {risk_score:.1f}/100 ({risk_level}). "
        f"Retrieved {len(citations)} verified threat-intel reference(s). "
        f"Simulation mode: {settings.SIMULATION_MODE}."
    )

    evidence_md = "\n".join(f"- {item}" for item in verified_evidence) or "- None recorded."
    hypo_md = "\n".join(f"- {item}" for item in ai_hypotheses) or "- None."
    actions_md = "\n".join(
        f"{s['step']}. `{s['action_type']}` on `{s['target']}` — {s['description']} "
        f"(approval_required={s['requires_approval']}, simulated=True)"
        for s in mitigation_steps
    ) or "- No containment actions required."

    report_md = (
        f"# {title}\n\n"
        f"**Executive Summary:** {exec_summary}\n\n"
        f"## Risk Rationale\n{risk['rationale']}\n\n"
        f"## Verified Evidence\n{evidence_md}\n\n"
        f"## AI-Generated Hypotheses (Verify Before Action)\n{hypo_md}\n\n"
        f"## Recommended Simulated Mitigations\n{actions_md}\n"
    )

    # Create pending AnalystApproval rows for consequential actions only
    approval_candidates = [s for s in mitigation_steps if s["requires_approval"]]
    has_approvals = len(approval_candidates) > 0 and risk_level in ("Medium", "High", "Critical")

    report_status = "pending_approval" if has_approvals else ("open" if det["is_malicious"] else "closed")
    report_row = IncidentReport(
        risk_assessment_id=state["risk_assessment_id"],
        title=title[:250],
        executive_summary=exec_summary,
        mitigation_steps_json=mitigation_steps,
        report_markdown=report_md,
        status=report_status,
        analyst_notified=bool(det["is_malicious"] or risk_level != "Low"),
        simulation_mode=True,
    )
    db.add(report_row)
    db.flush()

    pending_approvals: list[dict[str, Any]] = []
    if has_approvals:
        for step in approval_candidates:
            approval_row = AnalystApproval(
                incident_report_id=report_row.id,
                action_type=step["action_type"],
                target_identifier=step["target"],
                action_description=step["description"],
                decision="pending",
            )
            db.add(approval_row)
            db.flush()
            pending_approvals.append(
                {
                    "id": approval_row.id,
                    "action_type": approval_row.action_type,
                    "target_identifier": approval_row.target_identifier,
                    "decision": approval_row.decision,
                }
            )

    record_audit_log(
        db,
        actor_user_id=state.get("actor_user_id"),
        actor_agent="response_agent",
        action="incident_report_generated",
        entity_type="incident_reports",
        entity_id=report_row.id,
        details={
            "risk_level": risk_level,
            "status": report_status,
            "pending_approvals_count": len(pending_approvals),
            "simulation_mode": True,
        },
    )
    db.commit()

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    record_agent_trace(
        workflow_run_id=state["workflow_run_id"],
        agent_name="response_agent",
        status="success",
        latency_ms=elapsed_ms,
    )

    steps = list(state.get("agent_steps") or []) + ["response_agent"]
    return {
        **state,
        "incident_report_id": report_row.id,
        "incident_report": {
            "id": report_row.id,
            "title": report_row.title,
            "status": report_row.status,
            "executive_summary": report_row.executive_summary,
            "mitigation_steps": mitigation_steps,
            "report_markdown": report_md,
            "simulation_mode": True,
        },
        "pending_approvals": pending_approvals,
        "agent_steps": steps,
    }
