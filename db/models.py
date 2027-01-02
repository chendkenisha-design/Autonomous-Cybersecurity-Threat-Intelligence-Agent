"""All 10 PostgreSQL ORM tables for the Autonomous SOC Platform.

Relationship chain:
    security_events -> threat_detections -> investigations -> threat_intel_references
                                                |
                                                v
                                         risk_assessments -> incident_reports -> analyst_approvals
    model_versions -> threat_detections
    users -> analyst_approvals, audit_logs
    audit_logs (append-only record of decisions, approvals, and agent/user actions)
"""

from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, JSONType, UTCDateTime, generate_uuid, utc_now


# 1. USERS
class User(Base):
    """Authenticated platform users (RBAC: analyst, lead, admin)."""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('analyst', 'lead', 'admin')", name="valid_user_role"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(20), default="analyst", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, default=utc_now, onupdate=utc_now, nullable=False
    )

    # Relationships
    approvals: Mapped[list["AnalystApproval"]] = relationship(back_populates="reviewer")
    audit_logs: Mapped[list["AuditLog"]] = relationship(back_populates="actor_user")


# 2. MODEL VERSIONS
class ModelVersion(Base):
    """ML model registry metadata synced with MLflow runs."""

    __tablename__ = "model_versions"
    __table_args__ = (
        CheckConstraint(
            "model_type IN ('random_forest', 'xgboost', 'isolation_forest', 'ensemble')",
            name="valid_model_type",
        ),
        CheckConstraint(
            "status IN ('training', 'staging', 'active', 'archived', 'failed')",
            name="valid_model_status",
        ),
        Index("ix_model_versions_type_active", "model_type", "is_active"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    version: Mapped[str] = mapped_column(String(50), unique=True, nullable=False)
    model_type: Mapped[str] = mapped_column(String(32), nullable=False)
    dataset_version: Mapped[str] = mapped_column(String(100), default="cicids2017-v1", nullable=False)
    mlflow_run_id: Mapped[str | None] = mapped_column(String(100), index=True, nullable=True)
    artifact_path: Mapped[str] = mapped_column(String(500), nullable=False)
    metrics_json: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    feature_columns_json: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="staging", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, nullable=False)

    # Relationships
    detections: Mapped[list["ThreatDetection"]] = relationship(back_populates="model_version")


# 3. SECURITY EVENTS
class SecurityEvent(Base):
    """Normalized incoming security logs and network flow events (Agent 1 output)."""

    __tablename__ = "security_events"
    __table_args__ = (
        Index("ix_security_events_src_dst_time", "src_ip", "dst_ip", "event_timestamp"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    event_timestamp: Mapped[datetime] = mapped_column(UTCDateTime, index=True, nullable=False)
    source_system: Mapped[str] = mapped_column(String(100), default="cicids2017_upload", nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), default="network_flow", nullable=False)
    src_ip: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    dst_ip: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(20), nullable=True)
    iocs_json: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    features_json: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    raw_payload: Mapped[str | None] = mapped_column(Text, nullable=True)
    ingestion_batch_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, nullable=False)

    # Relationships
    detections: Mapped[list["ThreatDetection"]] = relationship(
        back_populates="security_event",
        cascade="all, delete-orphan",
    )


# 4. THREAT DETECTIONS
class ThreatDetection(Base):
    """ML classification & anomaly detection results (Agent 2 output)."""

    __tablename__ = "threat_detections"
    __table_args__ = (
        CheckConstraint("confidence >= 0.0 AND confidence <= 1.0", name="valid_confidence_range"),
        Index("ix_threat_detections_malicious_label", "is_malicious", "predicted_label"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    event_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_events.id", ondelete="CASCADE"), index=True, nullable=False
    )
    model_version_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("model_versions.id", ondelete="SET NULL"), index=True, nullable=True
    )
    predicted_label: Mapped[str] = mapped_column(String(100), nullable=False)
    is_malicious: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    anomaly_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    rf_prediction: Mapped[str | None] = mapped_column(String(100), nullable=True)
    xgb_prediction: Mapped[str | None] = mapped_column(String(100), nullable=True)
    is_anomaly: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    explanation_json: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, nullable=False)

    # Relationships
    security_event: Mapped["SecurityEvent"] = relationship(back_populates="detections")
    model_version: Mapped["ModelVersion | None"] = relationship(back_populates="detections")
    investigations: Mapped[list["Investigation"]] = relationship(
        back_populates="detection",
        cascade="all, delete-orphan",
    )


# 5. INVESTIGATIONS
class Investigation(Base):
    """Correlated event analysis and attack pattern hypotheses (Agent 3 output)."""

    __tablename__ = "investigations"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'running', 'completed', 'failed')",
            name="valid_investigation_status",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    detection_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("threat_detections.id", ondelete="CASCADE"), index=True, nullable=False
    )
    workflow_run_id: Mapped[str | None] = mapped_column(String(100), index=True, nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="completed", nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    suspected_attack_pattern: Mapped[str | None] = mapped_column(String(200), nullable=True)
    correlated_event_ids_json: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    verified_evidence_json: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    ai_hypotheses_json: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    prompt_injection_flagged: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, nullable=False)

    # Relationships
    detection: Mapped["ThreatDetection"] = relationship(back_populates="investigations")
    intel_references: Mapped[list["ThreatIntelReference"]] = relationship(
        back_populates="investigation",
        cascade="all, delete-orphan",
    )
    risk_assessment: Mapped["RiskAssessment | None"] = relationship(
        back_populates="investigation",
        uselist=False,
        cascade="all, delete-orphan",
    )


# 6. THREAT INTELLIGENCE REFERENCES
class ThreatIntelReference(Base):
    """RAG-retrieved cybersecurity citations from MITRE/NIST/CISA (Agent 4 output)."""

    __tablename__ = "threat_intel_references"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    investigation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("investigations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    source_name: Mapped[str] = mapped_column(String(120), index=True, nullable=False)
    document_title: Mapped[str] = mapped_column(String(300), nullable=False)
    document_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    mitre_technique_id: Mapped[str | None] = mapped_column(String(40), index=True, nullable=True)
    source_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    excerpt: Mapped[str] = mapped_column(Text, nullable=False)
    relevance_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    rerank_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    is_verified_source: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, nullable=False)

    # Relationships
    investigation: Mapped["Investigation"] = relationship(back_populates="intel_references")


# 7. RISK ASSESSMENTS
class RiskAssessment(Base):
    """Weighted severity scoring and factor breakdown (Agent 5 output)."""

    __tablename__ = "risk_assessments"
    __table_args__ = (
        CheckConstraint("risk_score >= 0.0 AND risk_score <= 100.0", name="valid_risk_score"),
        CheckConstraint(
            "risk_level IN ('Low', 'Medium', 'High', 'Critical')",
            name="valid_risk_level",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    investigation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("investigations.id", ondelete="CASCADE"),
        unique=True,
        index=True,
        nullable=False,
    )
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(20), index=True, nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    factor_breakdown_json: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, nullable=False)

    # Relationships
    investigation: Mapped["Investigation"] = relationship(back_populates="risk_assessment")
    incident_report: Mapped["IncidentReport | None"] = relationship(
        back_populates="risk_assessment",
        uselist=False,
        cascade="all, delete-orphan",
    )


# 8. INCIDENT REPORTS
class IncidentReport(Base):
    """Generated incident report & simulated mitigation plan (Agent 6 output)."""

    __tablename__ = "incident_reports"
    __table_args__ = (
        CheckConstraint(
            "status IN ('open', 'pending_approval', 'contained_simulated', 'rejected', 'closed')",
            name="valid_incident_status",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    risk_assessment_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("risk_assessments.id", ondelete="CASCADE"),
        unique=True,
        index=True,
        nullable=False,
    )
    title: Mapped[str] = mapped_column(String(250), nullable=False)
    executive_summary: Mapped[str] = mapped_column(Text, nullable=False)
    mitigation_steps_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONType, default=list, nullable=False
    )
    report_markdown: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="open", index=True, nullable=False)
    analyst_notified: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    simulation_mode: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, default=utc_now, onupdate=utc_now, nullable=False
    )

    # Relationships
    risk_assessment: Mapped["RiskAssessment"] = relationship(back_populates="incident_report")
    approvals: Mapped[list["AnalystApproval"]] = relationship(
        back_populates="incident_report",
        cascade="all, delete-orphan",
    )


# 9. ANALYST APPROVALS (Human-in-the-Loop Gate)
class AnalystApproval(Base):
    """Tracks human approval decisions before executing simulated containment actions."""

    __tablename__ = "analyst_approvals"
    __table_args__ = (
        CheckConstraint(
            "decision IN ('pending', 'approved', 'rejected')",
            name="valid_approval_decision",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    incident_report_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("incident_reports.id", ondelete="CASCADE"), index=True, nullable=False
    )
    reviewer_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), index=True, nullable=True
    )
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_identifier: Mapped[str] = mapped_column(String(200), nullable=False)
    action_description: Mapped[str] = mapped_column(Text, nullable=False)
    decision: Mapped[str] = mapped_column(String(20), default="pending", index=True, nullable=False)
    analyst_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    execution_result_json: Mapped[dict[str, Any] | None] = mapped_column(JSONType, nullable=True)
    requested_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, nullable=False)
    decided_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    # Relationships
    incident_report: Mapped["IncidentReport"] = relationship(back_populates="approvals")
    reviewer: Mapped["User | None"] = relationship(back_populates="approvals")


# 10. AUDIT LOGS (Append-only)
class AuditLog(Base):
    """Immutable audit log of agent decisions, user actions, and containment outcomes."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_logs_entity_time", "entity_type", "entity_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    actor_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), index=True, nullable=True
    )
    actor_agent: Mapped[str | None] = mapped_column(String(100), index=True, nullable=True)
    action: Mapped[str] = mapped_column(String(120), index=True, nullable=False)
    entity_type: Mapped[str] = mapped_column(String(64), nullable=False)
    entity_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    outcome: Mapped[str] = mapped_column(String(32), default="success", nullable=False)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utc_now, index=True, nullable=False)

    # Relationships
    actor_user: Mapped["User | None"] = relationship(back_populates="audit_logs")
