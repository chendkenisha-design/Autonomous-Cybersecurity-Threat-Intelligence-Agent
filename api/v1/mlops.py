"""MLOps & LLMOps monitoring endpoints: model versions, drift, RAG eval, traces, API stats."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import settings
from app.db.models import ModelVersion, SecurityEvent, User
from app.db.session import get_db
from app.ml.drift import detect_data_drift
from app.ml.predict import load_model_bundle
from app.schemas.soc import DriftCheckRequest
from app.services.telemetry import get_llmops_summary

router = APIRouter(prefix="/mlops", tags=["MLOps & LLMOps"])

# Lightweight in-process API stats updated by FastAPI middleware in app/main.py
api_runtime_stats: dict[str, Any] = {
    "total_requests": 0,
    "error_responses": 0,
    "total_latency_ms": 0.0,
}


@router.get("/models")
def list_model_versions(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = db.scalars(select(ModelVersion).order_by(desc(ModelVersion.created_at)).limit(50)).all()
    return [
        {
            "id": m.id,
            "name": m.name,
            "version": m.version,
            "model_type": m.model_type,
            "dataset_version": m.dataset_version,
            "mlflow_run_id": m.mlflow_run_id,
            "metrics": m.metrics_json,
            "feature_count": len(m.feature_columns_json or []),
            "status": m.status,
            "is_active": m.is_active,
            "created_at": m.created_at.isoformat(),
        }
        for m in rows
    ]


@router.get("/llmops")
def get_llmops_metrics(
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return real runtime agent execution traces, latency, tokens, and failure rates."""
    return get_llmops_summary()


@router.get("/rag-eval")
def get_rag_eval_report(
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return latest RAG/RAGAS evaluation report if generated, plus eval dataset size."""
    report_path = settings.resolve_path("./artifacts/reports/rag_eval_report.json")
    dataset_path = settings.resolve_path("./data/eval/rag_eval_dataset.json")
    dataset_count = 0
    if dataset_path.exists():
        dataset_count = len(json.loads(dataset_path.read_text(encoding="utf-8")))

    if report_path.exists():
        return {
            "report_available": True,
            "eval_dataset_size": dataset_count,
            "report": json.loads(report_path.read_text(encoding="utf-8")),
        }

    return {
        "report_available": False,
        "eval_dataset_size": dataset_count,
        "report": None,
        "message": "Run `python -m app.rag.evaluate_rag` (Module 7) to populate RAGAS metrics.",
    }


@router.post("/drift")
def run_drift_check(
    payload: DriftCheckRequest,
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Run live PSI + KS-test drift detection on recent DB events vs. training baseline."""
    try:
        bundle = load_model_bundle()
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No trained model bundle available yet. Run `python -m app.ml.train` first.",
        ) from exc

    events = db.scalars(
        select(SecurityEvent)
        .order_by(desc(SecurityEvent.created_at))
        .limit(payload.sample_limit)
    ).all()
    records = [ev.features_json for ev in events if ev.features_json]
    return detect_data_drift(records, bundle.preprocessor)


@router.get("/api-stats")
def get_api_stats(
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    total = int(api_runtime_stats["total_requests"])
    errors = int(api_runtime_stats["error_responses"])
    avg_ms = float(api_runtime_stats["total_latency_ms"]) / total if total > 0 else 0.0
    return {
        "total_requests": total,
        "error_responses": errors,
        "error_rate": round(errors / total, 4) if total > 0 else 0.0,
        "avg_latency_ms": round(avg_ms, 2),
    }
