"""Thread-safe LLMOps telemetry store tracking agent runs, latencies, tokens, and errors."""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from threading import Lock
from typing import Any


@dataclass
class AgentExecutionTrace:
    """Single agent step trace for LLMOps monitoring & dashboard display."""

    timestamp: str
    workflow_run_id: str
    agent_name: str
    status: str  # "success" | "error" | "skipped"
    latency_ms: float
    llm_provider: str | None = None
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    error_message: str | None = None


_lock = Lock()
_traces: deque[AgentExecutionTrace] = deque(maxlen=500)


def record_agent_trace(
    *,
    workflow_run_id: str,
    agent_name: str,
    status: str,
    latency_ms: float,
    llm_provider: str | None = None,
    prompt_tokens: int = 0,
    completion_tokens: int = 0,
    error_message: str | None = None,
) -> AgentExecutionTrace:
    """Record one agent execution step."""
    trace = AgentExecutionTrace(
        timestamp=datetime.now(UTC).isoformat(),
        workflow_run_id=workflow_run_id,
        agent_name=agent_name,
        status=status,
        latency_ms=round(float(latency_ms), 2),
        llm_provider=llm_provider,
        prompt_tokens=int(prompt_tokens),
        completion_tokens=int(completion_tokens),
        total_tokens=int(prompt_tokens + completion_tokens),
        error_message=error_message,
    )
    with _lock:
        _traces.appendleft(trace)
    return trace


def get_recent_traces(limit: int = 50) -> list[dict[str, Any]]:
    """Return newest agent execution traces."""
    with _lock:
        items = list(_traces)[:limit]
    return [asdict(item) for item in items]


def get_llmops_summary() -> dict[str, Any]:
    """Aggregate real runtime agent & LLM call statistics for the MLOps/LLMOps page."""
    with _lock:
        all_items = list(_traces)

    if not all_items:
        return {
            "total_agent_executions": 0,
            "failed_executions": 0,
            "error_rate": 0.0,
            "total_tokens": 0,
            "avg_latency_ms": 0.0,
            "by_agent": {},
            "recent_traces": [],
        }

    total = len(all_items)
    failed = sum(1 for t in all_items if t.status == "error")
    total_tokens = sum(t.total_tokens for t in all_items)
    avg_latency = sum(t.latency_ms for t in all_items) / total

    by_agent: dict[str, dict[str, Any]] = {}
    for t in all_items:
        bucket = by_agent.setdefault(
            t.agent_name,
            {"runs": 0, "errors": 0, "tokens": 0, "total_latency_ms": 0.0},
        )
        bucket["runs"] += 1
        if t.status == "error":
            bucket["errors"] += 1
        bucket["tokens"] += t.total_tokens
        bucket["total_latency_ms"] += t.latency_ms

    for bucket in by_agent.values():
        bucket["avg_latency_ms"] = round(bucket.pop("total_latency_ms") / max(bucket["runs"], 1), 2)

    return {
        "total_agent_executions": total,
        "failed_executions": failed,
        "error_rate": round(failed / total, 4),
        "total_tokens": total_tokens,
        "avg_latency_ms": round(avg_latency, 2),
        "by_agent": by_agent,
        "recent_traces": [asdict(t) for t in all_items[:25]],
    }


def clear_traces() -> None:
    """Reset in-memory traces (used in unit tests)."""
    with _lock:
        _traces.clear()
