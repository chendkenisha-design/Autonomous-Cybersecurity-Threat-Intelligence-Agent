"""ChromaDB persistent vector store with Sentence Transformers embeddings."""

from __future__ import annotations

import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any

import chromadb
from chromadb.config import Settings as ChromaSettings

from app.core.config import settings
from app.rag.ingest import DocumentChunk

logger = logging.getLogger(__name__)

EmbedFn = Callable[[list[str]], list[list[float]]]


class SentenceTransformerEmbedder:
    """Lazy-loading wrapper around Sentence Transformers (all-MiniLM-L6-v2)."""

    def __init__(self, model_name: str | None = None) -> None:
        self.model_name = model_name or settings.EMBEDDING_MODEL
        self._model: Any = None

    def _load(self) -> Any:
        if self._model is None:
            from sentence_transformers import SentenceTransformer

            logger.info("Loading embedding model: %s", self.model_name)
            self._model = SentenceTransformer(self.model_name)
        return self._model

    def __call__(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        model = self._load()
        embeddings = model.encode(texts, normalize_embeddings=True, show_progress_bar=False)
        return [vec.tolist() for vec in embeddings]


class ThreatIntelVectorStore:
    """Persistent ChromaDB collection storing embedded cybersecurity knowledge chunks."""

    def __init__(
        self,
        persist_dir: Path | None = None,
        collection_name: str = "soc_threat_intel",
        embed_fn: EmbedFn | None = None,
    ) -> None:
        self.persist_dir = Path(persist_dir or settings.resolve_path(settings.CHROMA_PERSIST_DIR))
        self.persist_dir.mkdir(parents=True, exist_ok=True)
        self.collection_name = collection_name
        self.embed_fn: EmbedFn = embed_fn or SentenceTransformerEmbedder()

        self.client = chromadb.PersistentClient(
            path=str(self.persist_dir),
            settings=ChromaSettings(anonymized_telemetry=False),
        )
        # Use cosine distance so similarity = 1 - distance is in [0, 1] for normalized vectors
        self.collection = self.client.get_or_create_collection(
            name=self.collection_name,
            metadata={"hnsw:space": "cosine"},
        )

    def upsert_chunks(self, chunks: list[DocumentChunk], batch_size: int = 64) -> int:
        """Embed and idempotently upsert document chunks into ChromaDB."""
        if not chunks:
            return 0

        total = 0
        for start in range(0, len(chunks), batch_size):
            batch = chunks[start : start + batch_size]
            ids = [c.chunk_id for c in batch]
            docs = [c.text for c in batch]
            metas = [c.metadata for c in batch]
            embeddings = self.embed_fn(docs)
            self.collection.upsert(
                ids=ids,
                documents=docs,
                metadatas=metas,
                embeddings=embeddings,
            )
            total += len(batch)
        return total

    def count(self) -> int:
        """Return total number of indexed chunks."""
        return int(self.collection.count())

    def semantic_search(
        self,
        query: str,
        top_k: int = 8,
        where: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Run cosine similarity search against ChromaDB."""
        total = self.count()
        if total == 0 or not query.strip():
            return []

        query_embedding = self.embed_fn([query])[0]
        kwargs: dict[str, Any] = {
            "query_embeddings": [query_embedding],
            "n_results": min(top_k, total),
            "include": ["documents", "metadatas", "distances"],
        }
        if where:
            kwargs["where"] = where

        raw = self.collection.query(**kwargs)
        ids = raw.get("ids", [[]])[0]
        docs = raw.get("documents", [[]])[0]
        metas = raw.get("metadatas", [[]])[0]
        dists = raw.get("distances", [[]])[0]

        results: list[dict[str, Any]] = []
        for cid, doc, meta, dist in zip(ids, docs, metas, dists, strict=True):
            # Convert cosine distance (0=identical, 2=opposite) -> similarity clamped to [0, 1]
            similarity = max(0.0, min(1.0, 1.0 - float(dist)))
            results.append(
                {
                    "chunk_id": cid,
                    "text": doc,
                    "metadata": meta or {},
                    "vector_score": round(similarity, 5),
                }
            )
        return results

    def get_all_chunks(self) -> list[dict[str, Any]]:
        """Fetch all stored chunks (used to construct the BM25 keyword index)."""
        if self.count() == 0:
            return []
        raw = self.collection.get(include=["documents", "metadatas"])
        ids = raw.get("ids", [])
        docs = raw.get("documents", [])
        metas = raw.get("metadatas", [])
        return [
            {"chunk_id": cid, "text": doc, "metadata": meta or {}}
            for cid, doc, meta in zip(ids, docs, metas, strict=True)
        ]

    def reset(self) -> None:
        """Delete and recreate the collection (useful for clean re-indexing)."""
        self.client.delete_collection(self.collection_name)
        self.collection = self.client.get_or_create_collection(
            name=self.collection_name,
            metadata={"hnsw:space": "cosine"},
        )
