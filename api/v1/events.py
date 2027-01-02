"""Event ingestion, CSV/JSON log upload, and ML threat detection endpoints."""

from __future__ import annotations

import csv
import io
import json
import uuid
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.agents.graph import run_soc_pipeline
from app.api.deps import get_current_user
from app.db.models import SecurityEvent, ThreatDetection, User
from app.db.session import get_db
from app.schemas.soc import EventIngestRequest

router = APIRouter(prefix="/events", tags=["Events & Detection"])

MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB safety limit
MAX_BATCH_EVENTS = 100


def _summarize_pipeline_result(state: dict[str, Any]) -> dict[str, Any]:
    return {
        "workflow_run_id": state.get("workflow_run_id"),
        "event_id": state.get("event_id"),
        "agent_steps": state.get("agent_steps", []),
        "prompt_injection_flagged": state.get("prompt_injection_flagged", False),
        "detection": state.get("detection"),
        "risk": state.get("risk"),
        "incident_report_id": state.get("incident_report_id"),
        "incident_status": (state.get("incident_report") or {}).get("status"),
        "pending_approvals_count": len(state.get("pending_approvals") or []),
    }


@router.post("/ingest", status_code=status.HTTP_201_CREATED)
def ingest_single_event(
    payload: EventIngestRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Ingest one security event and execute the 6-agent LangGraph SOC pipeline."""
    result = run_soc_pipeline(
        db,
        payload.event,
        source_system=payload.source_system,
        actor_user_id=current_user.id,
    )
    return _summarize_pipeline_result(result)


@router.post("/upload", status_code=status.HTTP_201_CREATED)
async def upload_log_file(
    file: UploadFile = File(...),
    max_rows: int = Query(default=25, ge=1, le=MAX_BATCH_EVENTS),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Upload a CSV or JSON security log file (max 5 MB) and analyze up to `max_rows` events."""
    filename = (file.filename or "").lower()
    if not (filename.endswith(".csv") or filename.endswith(".json")):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only .csv and .json security log files are supported.",
        )

    raw_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="File exceeds 5 MB upload limit.",
        )

    try:
        text = raw_bytes.decode("utf-8-sig", errors="replace")
        if filename.endswith(".csv"):
            reader = csv.DictReader(io.StringIO(text))
            records = [dict(row) for _, row in zip(range(max_rows), reader, strict=False)]
        else:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                records = [item for item in parsed[:max_rows] if isinstance(item, dict)]
            elif isinstance(parsed, dict):
                records = [parsed]
            else:
                raise ValueError("JSON upload must be an object or array of objects.")
    except (ValueError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Could not parse uploaded file: {exc}",
        ) from exc

    if not records:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file contains no valid event rows.",
        )

    batch_id = str(uuid.uuid4())
    results = []
    threats_found = 0
    for record in records:
        state = run_soc_pipeline(
            db,
            record,
            source_system=f"upload:{file.filename}"[:100],
            ingestion_batch_id=batch_id,
            actor_user_id=current_user.id,
        )
        summary = _summarize_pipeline_result(state)
        if (summary.get("detection") or {}).get("is_malicious"):
            threats_found += 1
        results.append(summary)

    return {
        "batch_id": batch_id,
        "filename": file.filename,
        "processed_count": len(results),
        "threats_detected": threats_found,
        "results": results,
    }


@router.get("")
def list_events_with_detections(
    limit: int = Query(default=50, ge=1, le=200),
    malicious_only: bool = Query(default=False),
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    """List ingested security events joined with their ML detection outputs."""
    stmt = (
        select(SecurityEvent, ThreatDetection)
        .outerjoin(ThreatDetection, ThreatDetection.event_id == SecurityEvent.id)
        .order_by(desc(SecurityEvent.created_at))
        .limit(limit)
    )
    if malicious_only:
        stmt = stmt.where(ThreatDetection.is_malicious.is_(True))

    rows = db.execute(stmt).all()
    items = []
    for ev, det in rows:
        items.append(
            {
                "event_id": ev.id,
                "event_timestamp": ev.event_timestamp.isoformat(),
                "source_system": ev.source_system,
                "src_ip": ev.src_ip,
                "dst_ip": ev.dst_ip,
                "dst_port": ev.dst_port,
                "protocol": ev.protocol,
                "iocs": ev.iocs_json,
                "detection": (
                    {
                        "id": det.id,
                        "predicted_label": det.predicted_label,
                        "is_malicious": det.is_malicious,
                        "confidence": round(det.confidence, 4),
                        "anomaly_score": round(det.anomaly_score, 4),
                        "is_anomaly": det.is_anomaly,
                        "rf_prediction": det.rf_prediction,
                        "xgb_prediction": det.xgb_prediction,
                        "explanation": det.explanation_json,
                    }
                    if det
                    else None
                ),
            }
        )
    return items
