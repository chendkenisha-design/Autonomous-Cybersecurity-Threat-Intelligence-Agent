"""Agent 5: Risk Assessment Agent (transparent weighted severity scoring & rationale)."""

from __future__ import annotations

import time
from typing import Any

from sqlalchemy.orm import Session

from app.agents.state import SOCState
from app.db.models import Investigation, RiskAssessment
from app.services.audit import record_audit_log
from app.services.telemetry import record_agent_trace

# Transparent base severity points (0..25) by attack class
_BASE_SEVERITY: dict[str, float] = {
    "BENIGN": 0.0,
    "UNKNOWN": 10.0,
    "PortScan": 12.0,
    "BruteForce": 19.0,
    "DoS": 21.0,
    "DDoS": 24.0,
    "WebAttack": 22.0,
    "Bot": 23.0,
    "Infiltration": 25.0,
    "Heartbleed": 25.0,
    "OtherAttack": 18.0,
}


def compute_risk_score(
    *,
    predicted_label: str,
    is_malicious: bool,
    confidence: float,
    anomaly_score: float,
    correlated_event_count: int,
    verified_citation_count: int,
    prompt_injection_flagged: bool,
) -> tuple[float, str, dict[str, Any], str]:
    """Compute explainable 0..100 risk score and tier (Low / Medium / High / Critical)."""
    base_pts = _BASE_SEVERITY.get(predicted_label, 15.0 if is_malicious else 2.0)

    # Confidence drives score upward for malicious labels, stays minimal for benign traffic
    ml_pts = (confidence * 35.0) if is_malicious else ((1.0 - confidence) * 15.0)
    anomaly_pts = anomaly_score * 20.0
    correlation_pts = min(max(correlated_event_count - 1, 0) * 2.5, 10.0)
    intel_pts = min(verified_citation_count * 2.5, 10.0) if is_malicious else 0.0
    injection_bonus = 15.0 if prompt_injection_flagged else 0.0

    raw_score = base_pts + ml_pts + anomaly_pts + correlation_pts + intel_pts + injection_bonus
    score = round(max(0.0, min(100.0, raw_score)), 2)

    if score >= 80.0:
        level = "Critical"
    elif score >= 55.0:
        level = "High"
    elif score >= 30.0:
        level = "Medium"
    else:
        level = "Low"

    breakdown = {
        "attack_base_severity_pts": round(base_pts, 2),
        "ml_confidence_pts": round(ml_pts, 2),
        "anomaly_score_pts": round(anomaly_pts, 2),
        "event_correlation_pts": round(correlation_pts, 2),
        "verified_intel_pts": round(intel_pts, 2),
        "prompt_injection_bonus_pts": round(injection_bonus, 2),
        "total_score": score,
    }

    rationale = (
        f"Risk classified as {level} ({score:.1f}/100) for '{predicted_label}': "
        f"base severity={base_pts:.1f}, ML confidence={ml_pts:.1f} (conf={confidence:.2f}), "
        f"anomaly={anomaly_pts:.1f} (score={anomaly_score:.2f}), "
        f"correlation={correlation_pts:.1f} ({correlated_event_count} events), "
        f"verified intel={intel_pts:.1f} ({verified_citation_count} citations)"
        + (f", prompt-injection penalty=+{injection_bonus:.1f}." if injection_bonus else ".")
    )
    return score, level, breakdown, rationale


def run_risk_agent(state: SOCState, db: Session) -> SOCState:
    """Evaluate incident severity, persist RiskAssessment, and explain scoring factors."""
    start = time.perf_counter()
    det = state["detection"]
    inv = state.get("investigation") or {}
    citations = state.get("rag_citations") or []

    # Ensure every risk assessment links to an Investigation row (benign fast-path support)
    inv_id = state.get("investigation_id")
    if not inv_id:
        light_inv = Investigation(
            detection_id=state["detection_id"],
            workflow_run_id=state["workflow_run_id"],
            status="completed",
            summary="Benign fast-path triage: deep LLM and RAG investigation skipped.",
            suspected_attack_pattern="None (Benign Traffic)",
            correlated_event_ids_json=[state["event_id"]],
            verified_evidence_json=[
                f"ML ensemble classified traffic as '{det['predicted_label']}' "
                f"(confidence={det['confidence']:.2f}, anomaly={det['anomaly_score']:.2f})."
            ],
            ai_hypotheses_json=[],
            prompt_injection_flagged=bool(state.get("prompt_injection_flagged", False)),
            latency_ms=0.0,
        )
        db.add(light_inv)
        db.flush()
        inv_id = light_inv.id

    verified_cit_count = sum(1 for c in citations if c.get("is_verified_source", False))
    corr_count = len(inv.get("correlated_event_ids") or [state["event_id"]])

    score, level, breakdown, rationale = compute_risk_score(
        predicted_label=str(det["predicted_label"]),
        is_malicious=bool(det["is_malicious"]),
        confidence=float(det["confidence"]),
        anomaly_score=float(det["anomaly_score"]),
        correlated_event_count=corr_count,
        verified_citation_count=verified_cit_count,
        prompt_injection_flagged=bool(state.get("prompt_injection_flagged", False)),
    )

    risk_row = RiskAssessment(
        investigation_id=inv_id,
        risk_score=score,
        risk_level=level,
        rationale=rationale,
        factor_breakdown_json=breakdown,
    )
    db.add(risk_row)
    db.flush()

    record_audit_log(
        db,
        actor_user_id=state.get("actor_user_id"),
        actor_agent="risk_agent",
        action="risk_assessment_completed",
        entity_type="risk_assessments",
        entity_id=risk_row.id,
        details={"risk_score": score, "risk_level": level, "breakdown": breakdown},
    )
    db.commit()

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    record_agent_trace(
        workflow_run_id=state["workflow_run_id"],
        agent_name="risk_agent",
        status="success",
        latency_ms=elapsed_ms,
    )

    steps = list(state.get("agent_steps") or []) + ["risk_agent"]
    return {
        **state,
        "investigation_id": inv_id,
        "risk_assessment_id": risk_row.id,
        "risk": {
            "id": risk_row.id,
            "risk_score": score,
            "risk_level": level,
            "rationale": rationale,
            "factor_breakdown": breakdown,
        },
        "agent_steps": steps,
    }
