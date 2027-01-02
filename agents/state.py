"""Shared LangGraph state passed across all six SOC AI agents."""

from __future__ import annotations

from typing import Any, TypedDict


class SOCState(TypedDict, total=False):
    """Mutable workflow state updated incrementally by Agents 1 through 6."""

    # Identifiers & context
    workflow_run_id: str
    ingestion_batch_id: str | None
    actor_user_id: str | None
    source_system: str

    # Raw input event (untrusted)
    raw_event: dict[str, Any]

    # Agent 1: Security Monitoring outputs
    normalized_event: dict[str, Any]
    event_id: str
    iocs: list[str]
    prompt_injection_flagged: bool
    prompt_injection_rules: list[str]

    # Agent 2: ML Threat Detection outputs
    detection_id: str
    detection: dict[str, Any]
    requires_investigation: bool

    # Agent 3: Threat Investigation outputs
    investigation_id: str | None
    investigation: dict[str, Any]

    # Agent 4: RAG Threat Intelligence outputs
    rag_citations: list[dict[str, Any]]
    rag_summary: str
    rag_citation_check: dict[str, Any]
    verified_evidence: list[str]
    ai_hypotheses: list[str]

    # Agent 5: Risk Assessment outputs
    risk_assessment_id: str
    risk: dict[str, Any]

    # Agent 6: Incident Response & Reporting outputs
    incident_report_id: str
    incident_report: dict[str, Any]
    pending_approvals: list[dict[str, Any]]

    # Audit & trace breadcrumbs
    agent_steps: list[str]
    errors: list[str]
