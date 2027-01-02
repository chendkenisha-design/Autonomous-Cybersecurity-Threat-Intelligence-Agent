"""LangGraph StateGraph orchestrating all six Autonomous SOC AI Agents.

Flow:
    START -> monitoring_agent -> detection_agent
        ├── (malicious / anomalous / prompt injection) -> investigation_agent -> intel_agent -> risk_agent -> response_agent -> END
        └── (clean benign fast path) ────────────────────────────────────────────────────────> risk_agent -> response_agent -> END
"""

from __future__ import annotations

import uuid
from typing import Any

from langgraph.graph import END, START, StateGraph
from sqlalchemy.orm import Session

from app.agents.detection_agent import PredictorFn, run_detection_agent
from app.agents.intel_agent import run_intel_agent
from app.agents.investigation_agent import run_investigation_agent
from app.agents.monitoring_agent import run_monitoring_agent
from app.agents.response_agent import run_response_agent
from app.agents.risk_agent import run_risk_agent
from app.agents.state import SOCState
from app.rag.retriever import HybridThreatIntelRetriever


def _route_after_detection(state: SOCState) -> str:
    """Conditional edge: investigate suspicious events deeply; fast-path clean benign traffic."""
    return "investigate" if state.get("requires_investigation", False) else "fast_path_risk"


def build_soc_graph(
    db: Session,
    *,
    predictor_fn: PredictorFn | None = None,
    retriever: HybridThreatIntelRetriever | None = None,
):
    """Compile the six-agent LangGraph StateGraph bound to the caller's DB session."""
    graph = StateGraph(SOCState)

    graph.add_node("monitoring_agent", lambda state: run_monitoring_agent(state, db))
    graph.add_node(
        "detection_agent",
        lambda state: run_detection_agent(state, db, predictor_fn=predictor_fn),
    )
    graph.add_node("investigation_agent", lambda state: run_investigation_agent(state, db))
    graph.add_node(
        "intel_agent",
        lambda state: run_intel_agent(state, db, retriever=retriever),
    )
    graph.add_node("risk_agent", lambda state: run_risk_agent(state, db))
    graph.add_node("response_agent", lambda state: run_response_agent(state, db))

    graph.add_edge(START, "monitoring_agent")
    graph.add_edge("monitoring_agent", "detection_agent")
    graph.add_conditional_edges(
        "detection_agent",
        _route_after_detection,
        {
            "investigate": "investigation_agent",
            "fast_path_risk": "risk_agent",
        },
    )
    graph.add_edge("investigation_agent", "intel_agent")
    graph.add_edge("intel_agent", "risk_agent")
    graph.add_edge("risk_agent", "response_agent")
    graph.add_edge("response_agent", END)

    return graph.compile()


def run_soc_pipeline(
    db: Session,
    raw_event: dict[str, Any],
    *,
    source_system: str = "api_ingest",
    ingestion_batch_id: str | None = None,
    actor_user_id: str | None = None,
    predictor_fn: PredictorFn | None = None,
    retriever: HybridThreatIntelRetriever | None = None,
) -> SOCState:
    """Execute the full six-agent LangGraph SOC workflow for one security event."""
    compiled = build_soc_graph(db, predictor_fn=predictor_fn, retriever=retriever)
    initial_state: SOCState = {
        "workflow_run_id": str(uuid.uuid4()),
        "source_system": source_system,
        "ingestion_batch_id": ingestion_batch_id,
        "actor_user_id": actor_user_id,
        "raw_event": raw_event,
        "agent_steps": [],
        "errors": [],
    }
    final_state: SOCState = compiled.invoke(initial_state)
    return final_state
