"""RAG & RAGAS evaluation pipeline over the curated cybersecurity QA dataset.

CLI usage (from autonomous-soc-agent/backend):
    python -m app.rag.evaluate_rag
    python -m app.rag.evaluate_rag --top-k 4 --skip-ragas
"""

from __future__ import annotations

import argparse
import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.agents.llm import build_chat_model, invoke_soc_llm
from app.core.config import settings
from app.rag.citations import (
    build_evidence_bundle,
    strip_unverified_citation_tags,
    validate_cited_tags,
)
from app.rag.retriever import HybridThreatIntelRetriever
from app.rag.vectorstore import ThreatIntelVectorStore

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

_EVAL_SYSTEM_PROMPT = (
    "You are a defensive Cybersecurity Threat Intelligence Assistant. "
    "Answer concisely using ONLY the retrieved sources inside <untrusted_data>. "
    "Cite claims with exact tags like [CIT-1], [CIT-2]."
)


def _run_ragas_if_available(
    samples: list[dict[str, Any]],
) -> dict[str, Any]:
    """Run RAGAS LLM-as-a-judge metrics when both `ragas` and an LLM are available."""
    llm_model, provider_label = build_chat_model()
    if llm_model is None:
        return {
            "status": "skipped",
            "reason": "No live LLM configured (GEMINI_API_KEY empty or Ollama unavailable).",
            "metrics": {},
        }

    try:
        from datasets import Dataset
        from ragas import evaluate
        from ragas.metrics import (
            answer_relevancy,
            context_precision,
            context_recall,
            faithfulness,
        )

        ragas_dataset = Dataset.from_dict(
            {
                "question": [s["question"] for s in samples],
                "answer": [s["answer"] for s in samples],
                "contexts": [s["contexts"] for s in samples],
                "ground_truth": [s["ground_truth"] for s in samples],
            }
        )
        result = evaluate(
            ragas_dataset,
            metrics=[faithfulness, answer_relevancy, context_precision, context_recall],
            llm=llm_model,
        )
        df = result.to_pandas()
        summary = {}
        for col in ("faithfulness", "answer_relevancy", "context_precision", "context_recall"):
            if col in df.columns:
                valid = df[col].dropna()
                if len(valid) > 0:
                    summary[col] = round(float(valid.mean()), 4)

        return {
            "status": "completed",
            "llm_provider": provider_label,
            "metrics": summary,
        }
    except Exception as exc:
        logger.warning("RAGAS evaluation skipped/failed cleanly: %s", exc)
        return {
            "status": "skipped",
            "reason": f"RAGAS execution unavailable: {exc}",
            "metrics": {},
        }


def evaluate_rag_pipeline(
    dataset_path: Path | None = None,
    output_path: Path | None = None,
    retriever: HybridThreatIntelRetriever | None = None,
    top_k: int = 4,
    run_ragas: bool = True,
) -> dict[str, Any]:
    """Evaluate hybrid retrieval accuracy, keyword coverage, citation validity, and RAGAS."""
    eval_file = dataset_path or settings.resolve_path("./data/eval/rag_eval_dataset.json")
    if not eval_file.exists():
        raise FileNotFoundError(f"RAG evaluation dataset not found: {eval_file}")

    qa_items: list[dict[str, Any]] = json.loads(eval_file.read_text(encoding="utf-8"))
    if not qa_items:
        raise ValueError("RAG evaluation dataset is empty.")

    if retriever is None:
        store = ThreatIntelVectorStore()
        retriever = HybridThreatIntelRetriever(store, use_reranker=False)

    source_hits = 0
    keyword_recall_scores: list[float] = []
    valid_citation_count = 0
    ragas_samples: list[dict[str, Any]] = []
    per_question_results: list[dict[str, Any]] = []

    for item in qa_items:
        question = item["question"]
        expected_source = item.get("expected_source", "")
        expected_keywords = [k.lower() for k in item.get("expected_keywords", [])]
        ground_truth = item.get("ground_truth", "")

        chunks = retriever.retrieve(question, top_k=top_k)
        bundle = build_evidence_bundle(chunks)

        retrieved_sources = [c.source_name for c in bundle.citations]
        source_hit = bool(expected_source and expected_source in retrieved_sources)
        if source_hit:
            source_hits += 1

        combined_context = " ".join(c.text for c in chunks).lower()
        if expected_keywords:
            matched_kw = sum(1 for kw in expected_keywords if kw in combined_context)
            kw_recall = matched_kw / len(expected_keywords)
        else:
            kw_recall = 1.0 if chunks else 0.0
        keyword_recall_scores.append(kw_recall)

        # Synthesize answer (uses live LLM if configured, else grounded extractive fallback)
        if bundle.citations and run_ragas:
            llm_res = invoke_soc_llm(
                _EVAL_SYSTEM_PROMPT,
                f"Question: {question}\n\nSources:\n{bundle.context_for_llm}",
            )
            if llm_res.text:
                answer = strip_unverified_citation_tags(llm_res.text, bundle.citations)
            else:
                answer = " ".join(
                    f"[{c.citation_tag}] {c.excerpt}" for c in bundle.citations[:2]
                )
        else:
            answer = " ".join(
                f"[{c.citation_tag}] {c.excerpt}" for c in bundle.citations[:2]
            )

        cit_check = validate_cited_tags(answer, bundle.citations)
        if cit_check["all_citations_valid"]:
            valid_citation_count += 1

        ragas_samples.append(
            {
                "question": question,
                "answer": answer,
                "contexts": [c.text for c in chunks] or ["No context retrieved."],
                "ground_truth": ground_truth,
            }
        )
        per_question_results.append(
            {
                "id": item.get("id"),
                "question": question,
                "expected_source": expected_source,
                "retrieved_sources": retrieved_sources,
                "source_hit": source_hit,
                "keyword_recall": round(kw_recall, 4),
                "all_citations_valid": cit_check["all_citations_valid"],
            }
        )

    total = len(qa_items)
    ragas_result = (
        _run_ragas_if_available(ragas_samples)
        if run_ragas
        else {"status": "skipped", "reason": "Skipped by --skip-ragas flag.", "metrics": {}}
    )

    report: dict[str, Any] = {
        "evaluated_at": datetime.now(UTC).isoformat(),
        "dataset_path": str(eval_file),
        "total_questions": total,
        "top_k": top_k,
        "retrieval_metrics": {
            "source_hit_rate": round(source_hits / total, 4),
            "avg_keyword_recall": round(sum(keyword_recall_scores) / total, 4),
            "citation_validity_rate": round(valid_citation_count / total, 4),
        },
        "ragas": ragas_result,
        "details": per_question_results,
    }

    report_file = output_path or settings.resolve_path("./artifacts/reports/rag_eval_report.json")
    report_file.parent.mkdir(parents=True, exist_ok=True)
    report_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
    logger.info(
        "RAG Eval complete (%d questions) | source_hit=%.2f | kw_recall=%.2f | citation_valid=%.2f",
        total,
        report["retrieval_metrics"]["source_hit_rate"],
        report["retrieval_metrics"]["avg_keyword_recall"],
        report["retrieval_metrics"]["citation_validity_rate"],
    )
    return report


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Evaluate RAG retrieval and RAGAS faithfulness.")
    parser.add_argument("--top-k", type=int, default=4)
    parser.add_argument("--skip-ragas", action="store_true", help="Run deterministic retrieval eval only.")
    return parser.parse_args()


if __name__ == "__main__":
    args = _parse_args()
    evaluate_rag_pipeline(top_k=args.top_k, run_ragas=not args.skip_ragas)
