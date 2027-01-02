"""SOC Overview Dashboard KPI and chart aggregation endpoint."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.db.models import (
    AnalystApproval,
    IncidentReport,
    RiskAssessment,
    SecurityEvent,
    ThreatDetection,
    User,
)
from app.db.session import get_db

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/overview")
def get_overview(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Return real database-computed KPIs, distributions, and recent alerts."""
    total_events = int(db.scalar(select(func.count(SecurityEvent.id))) or 0)
    detected_threats = int(
        db.scalar(select(func.count(ThreatDetection.id)).where(ThreatDetection.is_malicious.is_(True)))
        or 0
    )
    anomalies_detected = int(
        db.scalar(select(func.count(ThreatDetection.id)).where(ThreatDetection.is_anomaly.is_(True)))
        or 0
    )
    critical_incidents = int(
        db.scalar(
            select(func.count(RiskAssessment.id)).where(RiskAssessment.risk_level == "Critical")
        )
        or 0
    )
    pending_approvals = int(
        db.scalar(
            select(func.count(AnalystApproval.id)).where(AnalystApproval.decision == "pending")
        )
        or 0
    )
    total_incidents = int(db.scalar(select(func.count(IncidentReport.id))) or 0)

    # Threat label distribution
    label_rows = db.execute(
        select(ThreatDetection.predicted_label, func.count(ThreatDetection.id))
        .group_by(ThreatDetection.predicted_label)
        .order_by(desc(func.count(ThreatDetection.id)))
    ).all()
    threat_distribution = [{"label": str(lbl), "count": int(cnt)} for lbl, cnt in label_rows]

    # Risk tier distribution
    risk_rows = db.execute(
        select(RiskAssessment.risk_level, func.count(RiskAssessment.id)).group_by(
            RiskAssessment.risk_level
        )
    ).all()
    risk_counts = {str(level): int(cnt) for level, cnt in risk_rows}
    risk_distribution = [
        {"level": tier, "count": risk_counts.get(tier, 0)}
        for tier in ("Low", "Medium", "High", "Critical")
    ]

    # Recent alerts with risk + event context
    recent_rows = db.execute(
        select(ThreatDetection, SecurityEvent)
        .join(SecurityEvent, ThreatDetection.event_id == SecurityEvent.id)
        .order_by(desc(ThreatDetection.created_at))
        .limit(10)
    ).all()
    recent_alerts = [
        {
            "detection_id": det.id,
            "event_id": ev.id,
            "timestamp": det.created_at.isoformat(),
            "src_ip": ev.src_ip,
            "dst_ip": ev.dst_ip,
            "dst_port": ev.dst_port,
            "predicted_label": det.predicted_label,
            "is_malicious": det.is_malicious,
            "confidence": round(det.confidence, 4),
            "anomaly_score": round(det.anomaly_score, 4),
            "is_anomaly": det.is_anomaly,
        }
        for det, ev in recent_rows
    ]

    return {
        "kpis": {
            "total_events": total_events,
            "detected_threats": detected_threats,
            "anomalies_detected": anomalies_detected,
            "critical_incidents": critical_incidents,
            "pending_approvals": pending_approvals,
            "total_incidents": total_incidents,
        },
        "threat_distribution": threat_distribution,
        "risk_distribution": risk_distribution,
        "recent_alerts": recent_alerts,
    }
