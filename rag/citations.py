"""Grounded citation formatting, evidence/hypothesis separation, and citation validation."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from app.core.prompt_guard import wrap_untrusted_data
from app.rag.retriever import RetrievedChunk

_CIT_TAG_PATTERN = re.compile(r"\[CIT-(\d+)\]")


@dataclass
class CitationRecord:
    """Structured citation ready for PostgreSQL `threat_intel_references` and UI display."""

    citation_tag: str
    source_name: str
    document_title: str
    document_id: str
    mitre_technique_id: str | None
    source_url: str | None
    excerpt: str
    relevance_score: float
    rerank_score: float
    is_verified_source: bool
    prompt_injection_flagged: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "citation_tag": self.citation_tag,
            "source_name": self.source_name,
            "document_title": self.document_title,
            "document_id": self.document_id,
            "mitre_technique_id": self.mitre_technique_id,
            "source_url": self.source_url,
            "excerpt": self.excerpt,
            "relevance_score": self.relevance_score,
            "rerank_score": self.rerank_score,
            "is_verified_source": self.is_verified_source,
            "prompt_injection_flagged": self.prompt_injection_flagged,
        }


@dataclass
class EvidenceBundle:
    """Strictly separates verified retrieved evidence from AI-generated hypotheses."""

    citations: list[CitationRecord] = field(default_factory=list)
    verified_evidence: list[str] = field(default_factory=list)
    ai_hypotheses: list[str] = field(default_factory=list)
    context_for_llm: str = ""
    any_injection_flagged: bool = False


def build_evidence_bundle(
    chunks: list[RetrievedChunk],
    max_excerpt_chars: int = 450,
) -> EvidenceBundle:
    """Convert retrieved chunks into safe LLM context plus structured citation records."""
    if not chunks:
        return EvidenceBundle(
            citations=[],
            verified_evidence=[],
            ai_hypotheses=[],
            context_for_llm="NO_VERIFIED_EVIDENCE_FOUND",
            any_injection_flagged=False,
        )

    citations: list[CitationRecord] = []
    verified_lines: list[str] = []
    wrapped_blocks: list[str] = []
    any_flagged = False

    for idx, chunk in enumerate(chunks, start=1):
        meta = chunk.metadata or {}
        tag = f"CIT-{idx}"
        source_name = str(meta.get("source_name") or "Unknown Source")
        doc_title = str(meta.get("document_title") or "Untitled Document")
        doc_id = str(meta.get("document_id") or chunk.chunk_id)
        mitre_id = str(meta.get("mitre_technique_id") or "") or None
        source_url = str(meta.get("source_url") or "") or None
        excerpt = chunk.text[:max_excerpt_chars].strip()

        if chunk.prompt_injection_flagged:
            any_flagged = True

        citations.append(
            CitationRecord(
                citation_tag=tag,
                source_name=source_name,
                document_title=doc_title,
                document_id=doc_id,
                mitre_technique_id=mitre_id,
                source_url=source_url,
                excerpt=excerpt,
                relevance_score=round(max(chunk.vector_score, 0.0), 5),
                rerank_score=round(chunk.rerank_score, 5),
                is_verified_source=bool(meta.get("is_verified_source", True))
                and not chunk.prompt_injection_flagged,
                prompt_injection_flagged=chunk.prompt_injection_flagged,
            )
        )

        mitre_label = f" | {mitre_id}" if mitre_id else ""
        verified_lines.append(f"[{tag}] ({source_name} | {doc_id}{mitre_label}) {doc_title}")

        wrapped_chunk, _ = wrap_untrusted_data(
            source_label=f"{tag}:{source_name}:{doc_id}",
            raw_text=chunk.text,
            max_length=1500,
        )
        wrapped_blocks.append(f"[{tag}] {doc_title} ({source_name}{mitre_label})\n{wrapped_chunk}")

    return EvidenceBundle(
        citations=citations,
        verified_evidence=verified_lines,
        ai_hypotheses=[],
        context_for_llm="\n\n".join(wrapped_blocks),
        any_injection_flagged=any_flagged,
    )


def validate_cited_tags(answer_text: str, citations: list[CitationRecord]) -> dict[str, Any]:
    """Verify every [CIT-N] tag emitted by an LLM actually exists in retrieved evidence."""
    valid_tags = {c.citation_tag for c in citations}
    used_indices = _CIT_TAG_PATTERN.findall(answer_text or "")
    used_tags = sorted({f"CIT-{idx}" for idx in used_indices})

    verified = [t for t in used_tags if t in valid_tags]
    hallucinated = [t for t in used_tags if t not in valid_tags]

    return {
        "used_tags": used_tags,
        "verified_tags": verified,
        "hallucinated_tags": hallucinated,
        "all_citations_valid": len(hallucinated) == 0,
    }


def strip_unverified_citation_tags(answer_text: str, citations: list[CitationRecord]) -> str:
    """Remove any hallucinated [CIT-N] tags not backed by a real retrieved document."""
    valid_tags = {c.citation_tag for c in citations}

    def _replace(match: re.Match[str]) -> str:
        tag = f"CIT-{match.group(1)}"
        return match.group(0) if tag in valid_tags else "[unverified-citation-removed]"

    return _CIT_TAG_PATTERN.sub(_replace, answer_text or "")
