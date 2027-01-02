"""AI Investigation query endpoints (Agent 3 + Agent 4 evidence view)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.db.models import Investigation, ThreatDetection, User
from app.db.session import get_db

router = APIRouter(prefix="/investigations", tags=["AI Investigations"])


def _serialize_investigation(inv: Investigation) -> dict[str, Any]:
    det = inv.detection
    return {
        "id": inv.id,
        "detection_id": inv.detection_id,
        "workflow_run_id": inv.workflow_run_id,
        "status": inv.status,
        "summary": inv.summary,
        "suspected_attack_pattern": inv.suspected_attack_pattern,
        "correlated_event_ids": inv.correlated_event_ids_json,
        "verified_evidence": inv.verified_evidence_json,
        "ai_hypotheses": inv.ai_hypotheses_json,
        "prompt_injection_flagged": inv.prompt_injection_flagged,
        "latency_ms": inv.latency_ms,
        "created_at": inv.created_at.isoformat(),
        "detection": (
            {
                "predicted_label": det.predicted_label,
                "confidence": round(det.confidence, 4),
                "anomaly_score": round(det.anomaly_score, 4),
                "is_malicious": det.is_malicious,
            }
            if isinstance(det, ThreatDetection)
            else None
        ),
        "intel_references": [
            {
                "id": ref.id,
                "source_name": ref.source_name,
                "document_title": ref.document_title,
                "document_id": ref.document_id,
                "mitre_technique_id": ref.mitre_technique_id,
                "source_url": ref.source_url,
                "excerpt": ref.excerpt,
                "relevance_score": ref.relevance_score,
                "rerank_score": ref.rerank_score,
                "is_verified_source": ref.is_verified_source,
            }
            for ref in inv.intel_references
        ],
    }


@router.get("")
def list_investigations(
    limit: int = Query(default=50, ge=1, le=200),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(Investigation).order_by(desc(Investigation.created_at)).limit(limit)
    ).all()
    return [_serialize_investigation(inv) for inv in rows]


@router.get("/{investigation_id}")
def get_investigation(
    investigation_id: str,
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    inv = db.get(Investigation, investigation_id)
    if inv is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation not found.")
    return _serialize_investigation(inv)
