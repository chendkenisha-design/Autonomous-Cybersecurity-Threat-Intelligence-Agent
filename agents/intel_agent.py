"""Agent 4: RAG Threat Intelligence Agent (hybrid ChromaDB+BM25 retrieval + strict citations)."""

from __future__ import annotations

import logging
import time
from typing import Any

from sqlalchemy.orm import Session

from app.agents.llm import invoke_soc_llm
from app.agents.state import SOCState
from app.db.models import ThreatIntelReference
from app.rag.citations import (
    build_evidence_bundle,
    strip_unverified_citation_tags,
    validate_cited_tags,
)
from app.rag.retriever import HybridThreatIntelRetriever
from app.rag.vectorstore import ThreatIntelVectorStore
from app.services.audit import record_audit_log
from app.services.telemetry import record_agent_trace

logger = logging.getLogger(__name__)

_INTEL_SYSTEM_PROMPT = (
    "You are a defensive Threat Intelligence RAG Agent. "
    "Use ONLY the verified reference blocks inside <untrusted_data> and cite them using exact tags "
    "like [CIT-1] or [CIT-2]. NEVER invent MITRE IDs, CVEs, or citations. "
    "Clearly separate 'Verified Evidence:' from 'Analyst Hypotheses:'. "
    "If NO_VERIFIED_EVIDENCE_FOUND appears, state explicitly that no local reference matched."
)

_cached_retriever: HybridThreatIntelRetriever | None = None


def _get_default_retriever() -> HybridThreatIntelRetriever:
    global _cached_retriever
    if _cached_retriever is None:
        store = ThreatIntelVectorStore()
        _cached_retriever = HybridThreatIntelRetriever(store, use_reranker=False)
    return _cached_retriever


def run_intel_agent(
    state: SOCState,
    db: Session,
    retriever: HybridThreatIntelRetriever | None = None,
) -> SOCState:
    """Retrieve grounded MITRE/NIST/CISA threat intelligence and persist verified citations."""
    start = time.perf_counter()
    det = state["detection"]
    inv = state.get("investigation") or {}
    errors = list(state.get("errors") or [])

    label = str(det["predicted_label"])
    pattern = str(inv.get("suspected_attack_pattern") or label)
    query = f"{label} {pattern} MITRE ATT&CK mitigation incident response playbook"

    try:
        active_retriever = retriever or _get_default_retriever()
        chunks = active_retriever.retrieve(query, top_k=4)
        retrieval_status = "success"
        err_msg = None
    except Exception as exc:
        logger.warning("RAG retrieval failed: %s", exc)
        chunks = []
        retrieval_status = "error"
        err_msg = str(exc)
        errors.append(f"intel_agent: {err_msg}")

    bundle = build_evidence_bundle(chunks)

    # Persist every verified citation into `threat_intel_references`
    inv_id = state.get("investigation_id")
    citation_dicts: list[dict[str, Any]] = []
    if inv_id:
        for cit in bundle.citations:
            ref_row = ThreatIntelReference(
                investigation_id=inv_id,
                source_name=cit.source_name,
                document_title=cit.document_title,
                document_id=cit.document_id,
                mitre_technique_id=cit.mitre_technique_id,
                source_url=cit.source_url,
                excerpt=cit.excerpt,
                relevance_score=cit.relevance_score,
                rerank_score=cit.rerank_score,
                is_verified_source=cit.is_verified_source,
            )
            db.add(ref_row)
            citation_dicts.append(cit.to_dict())

    if not bundle.citations:
        rag_summary = (
            "No verified threat intelligence evidence was found in the local knowledge base "
            f"for query '{query}'. Do not fabricate references; analyst manual lookup recommended."
        )
        citation_check = {
            "used_tags": [],
            "verified_tags": [],
            "hallucinated_tags": [],
            "all_citations_valid": True,
        }
        llm_provider = "none"
        prompt_tokens = 0
        completion_tokens = 0
    else:
        user_prompt = (
            f"Question: Summarize MITRE/NIST/CISA threat intelligence and defensive mitigations "
            f"for detected threat '{label}' ({pattern}).\n\n"
            f"Retrieved Sources:\n{bundle.context_for_llm}"
        )
        llm_res = invoke_soc_llm(_INTEL_SYSTEM_PROMPT, user_prompt)
        llm_provider = llm_res.provider
        prompt_tokens = llm_res.prompt_tokens
        completion_tokens = llm_res.completion_tokens

        if llm_res.text:
            citation_check = validate_cited_tags(llm_res.text, bundle.citations)
            rag_summary = strip_unverified_citation_tags(llm_res.text, bundle.citations)
        else:
            # Grounded deterministic synthesis using ONLY real retrieved snippets
            lines = [
                f"Retrieved {len(bundle.citations)} verified cybersecurity reference(s) for '{label}':"
            ]
            for cit in bundle.citations:
                mitre_str = f" ({cit.mitre_technique_id})" if cit.mitre_technique_id else ""
                lines.append(
                    f"- [{cit.citation_tag}] {cit.source_name}{mitre_str}: {cit.document_title} "
                    f"(rerank={cit.rerank_score:.2f})"
                )
            rag_summary = "\n".join(lines)
            citation_check = validate_cited_tags(rag_summary, bundle.citations)

    verified_evidence = list(state.get("verified_evidence") or []) + bundle.verified_evidence
    ai_hypotheses = list(state.get("ai_hypotheses") or [])
    if bundle.any_injection_flagged:
        ai_hypotheses.append(
            "Warning: One or more retrieved RAG chunks triggered prompt-injection guard and were downgraded."
        )

    record_audit_log(
        db,
        actor_user_id=state.get("actor_user_id"),
        actor_agent="intel_agent",
        action="rag_threat_intel_retrieved",
        entity_type="investigations",
        entity_id=inv_id,
        outcome=retrieval_status,
        details={
            "query": query,
            "citations_count": len(citation_dicts),
            "all_citations_valid": citation_check["all_citations_valid"],
            "llm_provider": llm_provider,
        },
    )
    db.commit()

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    record_agent_trace(
        workflow_run_id=state["workflow_run_id"],
        agent_name="intel_agent",
        status=retrieval_status,
        latency_ms=elapsed_ms,
        llm_provider=llm_provider,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        error_message=err_msg,
    )

    steps = list(state.get("agent_steps") or []) + ["intel_agent"]
    return {
        **state,
        "rag_citations": citation_dicts,
        "rag_summary": rag_summary,
        "rag_citation_check": citation_check,
        "verified_evidence": verified_evidence,
        "ai_hypotheses": ai_hypotheses,
        "errors": errors,
        "agent_steps": steps,
    }
