"""Agent 2: ML Threat Detection Agent (RF + XGBoost + Isolation Forest + explanations)."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.state import SOCState
from app.db.models import ModelVersion, ThreatDetection
from app.ml.predict import predict_events
from app.services.audit import record_audit_log
from app.services.telemetry import record_agent_trace

PredictorFn = Callable[[list[dict[str, Any]]], list[dict[str, Any]]]


def run_detection_agent(
    state: SOCState,
    db: Session,
    predictor_fn: PredictorFn | None = None,
) -> SOCState:
    """Run trained ML ensemble on the normalized event and persist ThreatDetection."""
    start = time.perf_counter()
    norm = state["normalized_event"]
    features = norm.get("features") or {}
    errors = list(state.get("errors") or [])

    try:
        predict = predictor_fn or predict_events
        pred = predict([features])[0]
        status = "success"
        err_msg = None
    except Exception as exc:
        # Honest failure handling: never fabricate fake ML scores
        err_msg = str(exc)
        errors.append(f"detection_agent: {err_msg}")
        pred = {
            "model_version_tag": "unavailable",
            "predicted_label": "UNKNOWN",
            "is_malicious": False,
            "confidence": 0.0,
            "anomaly_score": 0.0,
            "is_anomaly": False,
            "rf_prediction": None,
            "xgb_prediction": None,
            "explanation": {"method": "model_unavailable", "top_features": [], "error": err_msg},
        }
        status = "error"

    active_model = db.scalar(
        select(ModelVersion)
        .where(ModelVersion.model_type == "ensemble", ModelVersion.is_active.is_(True))
        .limit(1)
    )

    detection_row = ThreatDetection(
        event_id=state["event_id"],
        model_version_id=active_model.id if active_model else None,
        predicted_label=str(pred["predicted_label"]),
        is_malicious=bool(pred["is_malicious"]),
        confidence=float(max(0.0, min(1.0, pred["confidence"]))),
        anomaly_score=float(max(0.0, min(1.0, pred["anomaly_score"]))),
        rf_prediction=pred.get("rf_prediction"),
        xgb_prediction=pred.get("xgb_prediction"),
        is_anomaly=bool(pred["is_anomaly"]),
        explanation_json=pred.get("explanation") or {},
    )
    db.add(detection_row)
    db.flush()

    requires_investigation = bool(
        detection_row.is_malicious
        or detection_row.is_anomaly
        or detection_row.anomaly_score >= 0.7
        or state.get("prompt_injection_flagged", False)
    )

    record_audit_log(
        db,
        actor_user_id=state.get("actor_user_id"),
        actor_agent="detection_agent",
        action="ml_detection_completed",
        entity_type="threat_detections",
        entity_id=detection_row.id,
        outcome=status,
        details={
            "predicted_label": detection_row.predicted_label,
            "confidence": detection_row.confidence,
            "anomaly_score": detection_row.anomaly_score,
            "requires_investigation": requires_investigation,
        },
    )
    db.commit()

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    record_agent_trace(
        workflow_run_id=state["workflow_run_id"],
        agent_name="detection_agent",
        status=status,
        latency_ms=elapsed_ms,
        error_message=err_msg,
    )

    steps = list(state.get("agent_steps") or []) + ["detection_agent"]
    return {
        **state,
        "detection_id": detection_row.id,
        "detection": {
            "id": detection_row.id,
            "predicted_label": detection_row.predicted_label,
            "is_malicious": detection_row.is_malicious,
            "confidence": detection_row.confidence,
            "anomaly_score": detection_row.anomaly_score,
            "is_anomaly": detection_row.is_anomaly,
            "rf_prediction": detection_row.rf_prediction,
            "xgb_prediction": detection_row.xgb_prediction,
            "explanation": detection_row.explanation_json,
            "model_version_tag": pred.get("model_version_tag"),
        },
        "requires_investigation": requires_investigation,
        "errors": errors,
        "agent_steps": steps,
    }
