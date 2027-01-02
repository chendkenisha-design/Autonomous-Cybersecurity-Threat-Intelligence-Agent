"""Hybrid threat intelligence retriever: Vector (ChromaDB) + BM25 + RRF + Reranking + Prompt Guard."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any

from rank_bm25 import BM25Okapi, BM25Plus

from app.core.config import settings
from app.core.prompt_guard import scan_untrusted_text
from app.rag.vectorstore import ThreatIntelVectorStore

logger = logging.getLogger(__name__)

_TOKEN_PATTERN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.\-]*")


def _tokenize(text: str) -> list[str]:
    """Tokenize preserving cybersecurity IDs like T1498, CVE-2014-0160, and 800-61."""
    return [tok.lower() for tok in _TOKEN_PATTERN.findall(text)]


@dataclass
class RetrievedChunk:
    """Verified, prompt-guard-scanned chunk ready for citation and LLM context."""

    chunk_id: str
    text: str
    metadata: dict[str, Any]
    vector_score: float
    bm25_score: float
    rrf_score: float
    rerank_score: float
    prompt_injection_flagged: bool
    matched_injection_rules: tuple[str, ...]


class CrossEncoderReranker:
    """Optional cross-encoder reranker (falls back gracefully when offline or disabled)."""

    def __init__(self, model_name: str | None = None, enabled: bool = True) -> None:
        self.model_name = model_name or settings.RERANKER_MODEL
        self.enabled = enabled
        self._model: Any = None
        self._failed_load = False

    def score(self, query: str, documents: list[str]) -> list[float] | None:
        if not self.enabled or self._failed_load or not documents:
            return None
        try:
            if self._model is None:
                from sentence_transformers import CrossEncoder

                logger.info("Loading reranker model: %s", self.model_name)
                self._model = CrossEncoder(self.model_name)
            pairs = [(query, doc) for doc in documents]
            scores = self._model.predict(pairs)
            # Sigmoid-normalize logits roughly into (0, 1) for easy threshold comparison
            import math

            return [round(1.0 / (1.0 + math.exp(-max(min(float(s), 20.0), -20.0))), 5) for s in scores]
        except Exception as exc:
            logger.warning("Cross-encoder reranker unavailable; using RRF fallback (%s).", exc)
            self._failed_load = True
            return None


class HybridThreatIntelRetriever:
    """Combines ChromaDB semantic search + BM25 lexical search via RRF and optional reranking."""

    def __init__(
        self,
        vector_store: ThreatIntelVectorStore,
        use_reranker: bool = True,
        rrf_k: int = 60,
    ) -> None:
        self.vector_store = vector_store
        self.reranker = CrossEncoderReranker(enabled=use_reranker)
        self.rrf_k = rrf_k
        self._bm25_chunks: list[dict[str, Any]] = []
        self._bm25_tokens: list[set[str]] = []
        self._bm25_index: BM25Okapi | BM25Plus | None = None
        self.refresh_bm25()

    def refresh_bm25(self) -> None:
        """Rebuild the in-memory BM25 index from all chunks persisted in ChromaDB."""
        chunks = self.vector_store.get_all_chunks()
        self._bm25_chunks = chunks
        if chunks:
            tokenized_corpus = [_tokenize(c["text"]) for c in chunks]
            self._bm25_tokens = [set(toks) for toks in tokenized_corpus]
            # BM25Okapi collapses IDF to 0.0 when N=2 and df=1; use BM25Plus for tiny corpora
            if len(chunks) < 4:
                self._bm25_index = BM25Plus(tokenized_corpus)
            else:
                self._bm25_index = BM25Okapi(tokenized_corpus)
        else:
            self._bm25_tokens = []
            self._bm25_index = None

    def _bm25_search(self, query: str, top_k: int) -> list[dict[str, Any]]:
        if not self._bm25_index or not self._bm25_chunks:
            return []
        query_tokens = _tokenize(query)
        if not query_tokens:
            return []
        query_token_set = set(query_tokens)
        raw_scores = self._bm25_index.get_scores(query_tokens)
        ranked_indices = sorted(
            range(len(raw_scores)),
            key=lambda idx: float(raw_scores[idx]),
            reverse=True,
        )[:top_k]

        results: list[dict[str, Any]] = []
        for idx in ranked_indices:
            # Require at least one real lexical token match (avoids BM25Plus baseline noise)
            if not (query_token_set & self._bm25_tokens[idx]):
                continue
            score = float(raw_scores[idx])
            if score <= 0.0:
                continue
            item = dict(self._bm25_chunks[idx])
            item["bm25_score"] = round(score, 5)
            results.append(item)
        return results

    def retrieve(
        self,
        query: str,
        top_k: int = 5,
        candidate_k: int = 12,
        min_vector_or_bm25: float = 0.05,
        source_filter: str | None = None,
    ) -> list[RetrievedChunk]:
        """Run hybrid retrieval, fuse with RRF, optionally rerank, and scan for prompt injection."""
        if not query.strip() or self.vector_store.count() == 0:
            return []

        where = {"source_name": source_filter} if source_filter else None
        vec_hits = self.vector_store.semantic_search(query, top_k=candidate_k, where=where)
        bm25_hits = self._bm25_search(query, top_k=candidate_k)
        if source_filter:
            bm25_hits = [h for h in bm25_hits if h.get("metadata", {}).get("source_name") == source_filter]

        merged: dict[str, dict[str, Any]] = {}
        for rank, hit in enumerate(vec_hits, start=1):
            cid = hit["chunk_id"]
            entry = merged.setdefault(
                cid,
                {
                    "chunk_id": cid,
                    "text": hit["text"],
                    "metadata": hit["metadata"],
                    "vector_score": 0.0,
                    "bm25_score": 0.0,
                    "rrf_score": 0.0,
                },
            )
            entry["vector_score"] = hit["vector_score"]
            entry["rrf_score"] += 1.0 / (self.rrf_k + rank)

        for rank, hit in enumerate(bm25_hits, start=1):
            cid = hit["chunk_id"]
            entry = merged.setdefault(
                cid,
                {
                    "chunk_id": cid,
                    "text": hit["text"],
                    "metadata": hit["metadata"],
                    "vector_score": 0.0,
                    "bm25_score": 0.0,
                    "rrf_score": 0.0,
                },
            )
            entry["bm25_score"] = hit["bm25_score"]
            entry["rrf_score"] += 1.0 / (self.rrf_k + rank)

        # Drop weak noise candidates so RAG honestly says "no verified evidence"
        candidates = [
            item
            for item in merged.values()
            if item["vector_score"] >= min_vector_or_bm25 or item["bm25_score"] > 0.0
        ]
        if not candidates:
            return []

        candidates.sort(key=lambda item: item["rrf_score"], reverse=True)
        candidates = candidates[:candidate_k]

        rerank_scores = self.reranker.score(query, [c["text"] for c in candidates])
        # Normalize fallback RRF score smoothly into [0, 1] for display
        max_rrf = max(c["rrf_score"] for c in candidates) or 1.0
        results: list[RetrievedChunk] = []

        for idx, cand in enumerate(candidates):
            r_score = rerank_scores[idx] if rerank_scores is not None else round(cand["rrf_score"] / max_rrf, 5)
            guard = scan_untrusted_text(cand["text"])
            results.append(
                RetrievedChunk(
                    chunk_id=cand["chunk_id"],
                    text=guard.sanitized_text,
                    metadata=cand["metadata"],
                    vector_score=cand["vector_score"],
                    bm25_score=cand["bm25_score"],
                    rrf_score=round(cand["rrf_score"], 6),
                    rerank_score=r_score,
                    prompt_injection_flagged=guard.is_suspicious,
                    matched_injection_rules=guard.matched_rules,
                )
            )

        results.sort(key=lambda item: item.rerank_score, reverse=True)
        return results[:top_k]
