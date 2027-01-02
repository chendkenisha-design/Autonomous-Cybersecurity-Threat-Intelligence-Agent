"""Module 7 tests: RAG evaluation report generation and pre-deployment ML validation gate."""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path

from app.ml.train import train_pipeline
from app.ml.validate_model import validate_model_bundle
from app.rag.evaluate_rag import evaluate_rag_pipeline
from app.rag.ingest import ingest_directory
from app.rag.retriever import HybridThreatIntelRetriever
from app.rag.vectorstore import ThreatIntelVectorStore
from tests.test_module2_ml import _make_sample_csv


def _fake_embedder(texts: list[str], dim: int = 32) -> list[list[float]]:
    vectors = []
    for text in texts:
        vec = [0.0] * dim
        for tok in text.lower().split():
            h = hashlib.md5(tok.encode("utf-8")).digest()[0] % dim
            vec[h] += 1.0
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        vectors.append([v / norm for v in vec])
    return vectors


def test_rag_evaluation_pipeline_writes_report(tmp_path: Path) -> None:
    kb_dir = tmp_path / "kb"
    kb_dir.mkdir()
    (kb_dir / "mitre.md").write_text(
        "Source: MITRE ATT&CK\nDocument-ID: M-T1498\n\n"
        "## T1498 Network Denial of Service\n"
        "Use rate limiting and SYN cookies to mitigate DDoS attacks.\n",
        encoding="utf-8",
    )
    (kb_dir / "nist.md").write_text(
        "Source: NIST\nDocument-ID: NIST-CSF\n\n"
        "## NIST CSF 2.0\n"
        "Six functions: Govern, Identify, Protect, Detect, Respond, Recover.\n",
        encoding="utf-8",
    )

    store = ThreatIntelVectorStore(
        persist_dir=tmp_path / "chroma",
        collection_name="test_eval_rag",
        embed_fn=_fake_embedder,
    )
    store.upsert_chunks(ingest_directory(kb_dir))
    retriever = HybridThreatIntelRetriever(store, use_reranker=False)

    eval_ds = tmp_path / "eval.json"
    eval_ds.write_text(
        json.dumps(
            [
                {
                    "id": "q1",
                    "question": "How do you mitigate T1498 DDoS?",
                    "expected_source": "MITRE ATT&CK",
                    "expected_keywords": ["rate limiting", "SYN"],
                    "ground_truth": "Use rate limiting and SYN cookies.",
                },
                {
                    "id": "q2",
                    "question": "What are the NIST CSF 2.0 functions?",
                    "expected_source": "NIST",
                    "expected_keywords": ["Govern", "Detect", "Respond"],
                    "ground_truth": "Govern, Identify, Protect, Detect, Respond, Recover.",
                },
            ]
        ),
        encoding="utf-8",
    )

    report_path = tmp_path / "rag_eval_report.json"
    report = evaluate_rag_pipeline(
        dataset_path=eval_ds,
        output_path=report_path,
        retriever=retriever,
        top_k=2,
        run_ragas=False,
    )
    assert report_path.exists()
    assert report["total_questions"] == 2
    assert report["retrieval_metrics"]["source_hit_rate"] == 1.0
    assert report["retrieval_metrics"]["avg_keyword_recall"] == 1.0
    assert report["retrieval_metrics"]["citation_validity_rate"] == 1.0
    assert report["ragas"]["status"] == "skipped"


def test_model_validation_gate_pass_and_fail(tmp_path: Path) -> None:
    data_dir = _make_sample_csv(tmp_path, n_per_class=45)
    models_dir = tmp_path / "models"
    reports_dir = tmp_path / "reports"
    mlflow_db = tmp_path / "mlflow.db"

    train_pipeline(
        data_dir=data_dir,
        output_dir=models_dir,
        reports_dir=reports_dir,
        version_tag="gate-v1",
        n_estimators=20,
        mlflow_tracking_uri=f"sqlite:///{mlflow_db.as_posix()}",
        register_db=False,
    )

    bundle_dir = models_dir / "gate-v1"
    ok_res = validate_model_bundle(bundle_dir=bundle_dir, min_accuracy=0.75, min_f1_macro=0.75, max_fpr=0.25)
    assert ok_res["passed"] is True
    assert ok_res["failures"] == []

    strict_res = validate_model_bundle(bundle_dir=bundle_dir, min_accuracy=1.01, min_f1_macro=1.01, max_fpr=0.0)
    assert strict_res["passed"] is False
    assert len(strict_res["failures"]) >= 2
