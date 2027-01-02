"""Ingest all cybersecurity documents from data/knowledge_base/ into ChromaDB.

Usage (from autonomous-soc-agent/):
    python scripts/ingest_knowledge_base.py
    python scripts/ingest_knowledge_base.py --reset
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import settings  # noqa: E402
from app.rag.ingest import ingest_directory  # noqa: E402
from app.rag.retriever import HybridThreatIntelRetriever  # noqa: E402
from app.rag.vectorstore import ThreatIntelVectorStore  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Index RAG cybersecurity knowledge base into ChromaDB.")
    parser.add_argument("--kb-dir", type=Path, default=None, help="Directory with PDF/TXT/MD/JSON docs.")
    parser.add_argument("--chunk-size", type=int, default=800)
    parser.add_argument("--chunk-overlap", type=int, default=120)
    parser.add_argument("--reset", action="store_true", help="Clear existing collection before indexing.")
    args = parser.parse_args()

    kb_dir = args.kb_dir or settings.resolve_path(settings.KNOWLEDGE_BASE_DIR)
    print(f"[INFO] Scanning knowledge base directory: {kb_dir}")
    chunks = ingest_directory(kb_dir, chunk_size=args.chunk_size, chunk_overlap=args.chunk_overlap)
    print(f"[INFO] Prepared {len(chunks)} chunks from documents.")

    store = ThreatIntelVectorStore()
    if args.reset:
        print("[INFO] Resetting existing ChromaDB collection...")
        store.reset()

    indexed = store.upsert_chunks(chunks)
    print(f"[OK] Upserted {indexed} chunks. Total stored chunks: {store.count()}")

    # Sanity-check hybrid retrieval on one MITRE query
    retriever = HybridThreatIntelRetriever(store, use_reranker=False)
    hits = retriever.retrieve("MITRE T1498 DDoS mitigation", top_k=2)
    print("[CHECK] Sample hybrid query 'MITRE T1498 DDoS mitigation':")
    for idx, hit in enumerate(hits, start=1):
        print(
            f"  {idx}. [{hit.metadata.get('source_name')}] "
            f"{hit.metadata.get('document_id')} | mitre={hit.metadata.get('mitre_technique_id')} "
            f"| rerank={hit.rerank_score:.3f}"
        )


if __name__ == "__main__":
    main()
