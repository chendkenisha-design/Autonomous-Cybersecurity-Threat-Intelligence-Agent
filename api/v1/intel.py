"""RAG Threat Intelligence search and knowledge base stats endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends

from app.agents.llm import invoke_soc_llm
from app.api.deps import get_current_user
from app.core.config import settings
from app.db.models import User
from app.rag.citations import (
    build_evidence_bundle,
    strip_unverified_citation_tags,
    validate_cited_tags,
)
from app.rag.retriever import HybridThreatIntelRetriever
from app.rag.vectorstore import ThreatIntelVectorStore
from app.schemas.soc import RAGSearchRequest

router = APIRouter(prefix="/intel", tags=["Threat Intelligence (RAG)"])

_SEARCH_SYSTEM_PROMPT = (
    "You are a defensive Cybersecurity Threat Intelligence Assistant. "
    "Answer ONLY using the retrieved sources inside <untrusted_data>. "
    "Cite every factual claim with exact tags like [CIT-1], [CIT-2]. "
    "Never invent CVEs, MITRE IDs, or references. Separate verified evidence from hypotheses."
)

_cached_store: ThreatIntelVectorStore | None = None
_cached_retriever: HybridThreatIntelRetriever | None = None


def _get_retriever() -> HybridThreatIntelRetriever:
    global _cached_store, _cached_retriever
    if _cached_store is None or _cached_retriever is None:
        _cached_store = ThreatIntelVectorStore()
        _cached_retriever = HybridThreatIntelRetriever(_cached_store, use_reranker=False)
    return _cached_retriever


@router.get("/stats")
def get_knowledge_base_stats(
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return indexed ChromaDB chunk count and knowledge-base file list."""
    kb_dir = settings.resolve_path(settings.KNOWLEDGE_BASE_DIR)
    files = sorted(p.name for p in kb_dir.glob("*") if p.is_file() and not p.name.startswith("."))
    try:
        retriever = _get_retriever()
        chunk_count = retriever.vector_store.count()
    except Exception:
        chunk_count = 0

    return {
        "indexed_chunks": chunk_count,
        "knowledge_base_files": files,
        "embedding_model": settings.EMBEDDING_MODEL,
        "collection_name": "soc_threat_intel",
    }


@router.post("/search")
def search_threat_intel(
    payload: RAGSearchRequest,
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Run hybrid BM25+Vector RAG search with strict citations and anti-injection wrapping."""
    retriever = _get_retriever()
    chunks = retriever.retrieve(
        payload.query,
        top_k=payload.top_k,
        source_filter=payload.source_filter,
    )
    bundle = build_evidence_bundle(chunks)

    if not bundle.citations:
        return {
            "query": payload.query,
            "answer": "No verified threat intelligence evidence matched your query in the local knowledge base.",
            "llm_provider": "none",
            "verified_evidence": [],
            "ai_hypotheses": [],
            "citations": [],
            "citation_check": {
                "used_tags": [],
                "verified_tags": [],
                "hallucinated_tags": [],
                "all_citations_valid": True,
            },
            "any_injection_flagged": False,
        }

    answer = ""
    llm_provider = "retrieval_only"
    if payload.synthesize:
        llm_res = invoke_soc_llm(
            _SEARCH_SYSTEM_PROMPT,
            f"Question: {payload.query}\n\nRetrieved Sources:\n{bundle.context_for_llm}",
        )
        llm_provider = llm_res.provider
        if llm_res.text:
            answer = strip_unverified_citation_tags(llm_res.text, bundle.citations)
        else:
            lines = [f"Found {len(bundle.citations)} verified source(s) matching your query:"]
            for cit in bundle.citations:
                mitre = f" ({cit.mitre_technique_id})" if cit.mitre_technique_id else ""
                lines.append(f"- [{cit.citation_tag}] {cit.source_name}{mitre}: {cit.excerpt[:220]}...")
            answer = "\n".join(lines)

    citation_check = validate_cited_tags(answer, bundle.citations)
    return {
        "query": payload.query,
        "answer": answer,
        "llm_provider": llm_provider,
        "verified_evidence": bundle.verified_evidence,
        "ai_hypotheses": [
            "Answer synthesis is interpretive; verify operational actions against official cited advisories."
        ]
        if payload.synthesize
        else [],
        "citations": [c.to_dict() for c in bundle.citations],
        "citation_check": citation_check,
        "any_injection_flagged": bundle.any_injection_flagged,
    }
