"""Agent 1: Security Monitoring Agent (collect, normalize, IOC extraction, prompt guard)."""

from __future__ import annotations

import json
import re
import time
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.agents.state import SOCState
from app.core.prompt_guard import scan_untrusted_text
from app.db.models import SecurityEvent
from app.services.audit import record_audit_log
from app.services.telemetry import record_agent_trace

_IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)

_META_KEYS = frozenset(
    {
        "src_ip",
        "source ip",
        "dst_ip",
        "destination ip",
        "src_port",
        "source port",
        "dst_port",
        "destination port",
        "protocol",
        "timestamp",
        "event_timestamp",
        "source_system",
        "event_type",
        "raw_payload",
        "label",
    }
)


def _safe_int(val: Any) -> int | None:
    try:
        return int(float(val)) if val is not None and str(val).strip() != "" else None
    except (ValueError, TypeError):
        return None


def _safe_timestamp(val: Any) -> datetime:
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=UTC)
    if isinstance(val, str) and val.strip():
        try:
            parsed = datetime.fromisoformat(val.strip().replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        except ValueError:
            pass
    return datetime.now(UTC)


def _extract_iocs(src_ip: str | None, dst_ip: str | None, raw_text: str) -> list[str]:
    iocs: list[str] = []
    for ip in (src_ip, dst_ip):
        if ip and ip not in iocs:
            iocs.append(ip)
    for match in _IPV4_PATTERN.findall(raw_text):
        if match not in iocs:
            iocs.append(match)
    for cve in _CVE_PATTERN.findall(raw_text):
        upper = cve.upper()
        if upper not in iocs:
            iocs.append(upper)
    return iocs[:25]


def run_monitoring_agent(state: SOCState, db: Session) -> SOCState:
    """Normalize raw event, scan untrusted text for prompt injection, and persist SecurityEvent."""
    start = time.perf_counter()
    raw = state.get("raw_event") or {}
    # Strip surrounding whitespace from incoming keys (handles raw CIC-IDS2017 dicts)
    cleaned_raw = {str(k).strip(): v for k, v in raw.items()}
    lower_map = {k.lower(): v for k, v in cleaned_raw.items()}

    src_ip = str(lower_map.get("src_ip") or lower_map.get("source ip") or "").strip() or None
    dst_ip = str(lower_map.get("dst_ip") or lower_map.get("destination ip") or "").strip() or None
    src_port = _safe_int(lower_map.get("src_port") or lower_map.get("source port"))
    dst_port = _safe_int(lower_map.get("dst_port") or lower_map.get("destination port"))
    protocol = str(lower_map.get("protocol") or "TCP").strip().upper()[:20]
    event_ts = _safe_timestamp(lower_map.get("event_timestamp") or lower_map.get("timestamp"))
    event_type = str(lower_map.get("event_type") or "network_flow").strip()[:64]
    source_system = str(
        state.get("source_system") or lower_map.get("source_system") or "api_ingest"
    ).strip()[:100]

    raw_payload_str = str(lower_map.get("raw_payload") or json.dumps(cleaned_raw, default=str))
    guard = scan_untrusted_text(raw_payload_str)
    iocs = _extract_iocs(src_ip, dst_ip, guard.sanitized_text)

    # Extract numeric flow features (preserve Destination Port as CIC feature too)
    features: dict[str, Any] = {}
    for k, v in cleaned_raw.items():
        if k.lower() in _META_KEYS and k.lower() not in ("destination port", "dst_port"):
            continue
        try:
            num = float(v)
            if num == num and abs(num) != float("inf"):
                features[k] = num
        except (ValueError, TypeError):
            continue
    if dst_port is not None and "Destination Port" not in features:
        features["Destination Port"] = float(dst_port)

    event_row = SecurityEvent(
        event_timestamp=event_ts,
        source_system=source_system,
        event_type=event_type,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        iocs_json=iocs,
        features_json=features,
        raw_payload=guard.sanitized_text[:4000],
        ingestion_batch_id=state.get("ingestion_batch_id"),
    )
    db.add(event_row)
    db.flush()

    record_audit_log(
        db,
        actor_user_id=state.get("actor_user_id"),
        actor_agent="monitoring_agent",
        action="event_normalized_and_ingested",
        entity_type="security_events",
        entity_id=event_row.id,
        details={
            "source_system": source_system,
            "prompt_injection_flagged": guard.is_suspicious,
            "matched_rules": list(guard.matched_rules),
            "ioc_count": len(iocs),
        },
    )
    db.commit()

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    record_agent_trace(
        workflow_run_id=state["workflow_run_id"],
        agent_name="monitoring_agent",
        status="success",
        latency_ms=elapsed_ms,
    )

    normalized = {
        "event_id": event_row.id,
        "event_timestamp": event_ts.isoformat(),
        "source_system": source_system,
        "event_type": event_type,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "features": features,
        "raw_payload_sanitized": guard.sanitized_text[:1200],
    }
    steps = list(state.get("agent_steps") or []) + ["monitoring_agent"]
    return {
        **state,
        "event_id": event_row.id,
        "normalized_event": normalized,
        "iocs": iocs,
        "prompt_injection_flagged": guard.is_suspicious,
        "prompt_injection_rules": list(guard.matched_rules),
        "agent_steps": steps,
    }
