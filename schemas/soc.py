"""Request/response schemas for SOC events, RAG search, and HITL approvals."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class EventIngestRequest(BaseModel):
    """Flexible normalized or raw CIC-IDS2017-style event payload."""

    source_system: str = Field(default="api_ingest", max_length=100)
    event: dict[str, Any] = Field(description="Network flow or security log key-value fields.")


class RAGSearchRequest(BaseModel):
    query: str = Field(min_length=2, max_length=500)
    top_k: int = Field(default=5, ge=1, le=12)
    source_filter: str | None = Field(default=None, max_length=120)
    synthesize: bool = Field(default=True)


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    analyst_notes: str | None = Field(default=None, max_length=2000)


class DriftCheckRequest(BaseModel):
    sample_limit: int = Field(default=200, ge=10, le=5000)
