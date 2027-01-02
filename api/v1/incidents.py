"""Risk assessments, incident reports, HITL analyst approvals, and audit log endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_roles
from app.core.security import APPROVER_ROLES
from app.db.models import (
    AnalystApproval,
    AuditLog,
    IncidentReport,
    RiskAssessment,
    User,
)
from app.db.session import get_db
from app.schemas.soc import ApprovalDecisionRequest
from app.services.simulator import process_approval_decision

router = APIRouter(tags=["Risk, Incidents & Approvals"])


@router.get("/risks")
def list_risk_assessments(
    limit: int = Query(default=50, ge=1, le=200),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(RiskAssessment).order_by(desc(RiskAssessment.created_at)).limit(limit)
    ).all()
    return [
        {
            "id": r.id,
            "investigation_id": r.investigation_id,
            "risk_score": r.risk_score,
            "risk_level": r.risk_level,
            "rationale": r.rationale,
            "factor_breakdown": r.factor_breakdown_json,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.get("/incidents")
def list_incident_reports(
    limit: int = Query(default=50, ge=1, le=200),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(IncidentReport).order_by(desc(IncidentReport.created_at)).limit(limit)
    ).all()
    return [
        {
            "id": inc.id,
            "risk_assessment_id": inc.risk_assessment_id,
            "title": inc.title,
            "executive_summary": inc.executive_summary,
            "mitigation_steps": inc.mitigation_steps_json,
            "report_markdown": inc.report_markdown,
            "status": inc.status,
            "analyst_notified": inc.analyst_notified,
            "simulation_mode": inc.simulation_mode,
            "created_at": inc.created_at.isoformat(),
            "approvals": [
                {
                    "id": a.id,
                    "action_type": a.action_type,
                    "target_identifier": a.target_identifier,
                    "action_description": a.action_description,
                    "decision": a.decision,
                    "analyst_notes": a.analyst_notes,
                    "execution_result": a.execution_result_json,
                    "requested_at": a.requested_at.isoformat(),
                    "decided_at": a.decided_at.isoformat() if a.decided_at else None,
                }
                for a in inc.approvals
            ],
        }
        for inc in rows
    ]


@router.get("/approvals")
def list_approvals(
    decision: str | None = Query(default=None),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    stmt = select(AnalystApproval).order_by(desc(AnalystApproval.requested_at)).limit(100)
    if decision:
        stmt = stmt.where(AnalystApproval.decision == decision)
    rows = db.scalars(stmt).all()
    return [
        {
            "id": a.id,
            "incident_report_id": a.incident_report_id,
            "reviewer_id": a.reviewer_id,
            "action_type": a.action_type,
            "target_identifier": a.target_identifier,
            "action_description": a.action_description,
            "decision": a.decision,
            "analyst_notes": a.analyst_notes,
            "execution_result": a.execution_result_json,
            "requested_at": a.requested_at.isoformat(),
            "decided_at": a.decided_at.isoformat() if a.decided_at else None,
        }
        for a in rows
    ]


@router.post("/approvals/{approval_id}/decision")
def decide_approval(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    reviewer: User = Depends(require_roles(APPROVER_ROLES)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Approve or reject a simulated containment action (requires `lead` or `admin` role)."""
    try:
        approval = process_approval_decision(
            db,
            approval_id=approval_id,
            reviewer=reviewer,
            decision=payload.decision,
            analyst_notes=payload.analyst_notes,
        )
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return {
        "id": approval.id,
        "decision": approval.decision,
        "reviewer_id": approval.reviewer_id,
        "execution_result": approval.execution_result_json,
        "decided_at": approval.decided_at.isoformat() if approval.decided_at else None,
    }


@router.get("/audit-logs")
def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=300),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = db.scalars(select(AuditLog).order_by(desc(AuditLog.created_at)).limit(limit)).all()
    return [
        {
            "id": log.id,
            "actor_user_id": log.actor_user_id,
            "actor_agent": log.actor_agent,
            "action": log.action,
            "entity_type": log.entity_type,
            "entity_id": log.entity_id,
            "outcome": log.outcome,
            "details": log.details_json,
            "created_at": log.created_at.isoformat(),
        }
        for log in rows
    ]
