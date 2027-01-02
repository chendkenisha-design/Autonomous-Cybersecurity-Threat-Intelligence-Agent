"""Pre-deployment ML model validation gate for MLOps & CI/CD.

Checks that the active (or specified) model bundle:
1. Contains all required serialized artifacts (`preprocessor.joblib`, RF, XGBoost, IF, metadata.json).
2. Meets minimum Accuracy, F1-macro, and maximum False Positive Rate (FPR) thresholds.
3. Successfully executes end-to-end smoke inference with finite probabilities.

CLI usage (from autonomous-soc-agent/backend):
    python -m app.ml.validate_model
    python -m app.ml.validate_model --min-f1 0.85 --max-fpr 0.05
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from app.ml.predict import load_model_bundle, predict_events


def validate_model_bundle(
    bundle_dir: Path | None = None,
    *,
    min_accuracy: float = 0.85,
    min_f1_macro: float = 0.85,
    max_fpr: float = 0.05,
) -> dict[str, Any]:
    """Validate a trained SOC model bundle before promotion or deployment."""
    bundle = load_model_bundle(bundle_dir=bundle_dir, force_reload=True)
    required_files = (
        "preprocessor.joblib",
        "random_forest.joblib",
        "xgboost.joblib",
        "isolation_forest.joblib",
        "metadata.json",
    )
    missing = [f for f in required_files if not (bundle.bundle_dir / f).exists()]
    if missing:
        raise FileNotFoundError(f"Model bundle {bundle.version_tag} is missing files: {missing}")

    ens_metrics = (bundle.metadata.get("test_metrics") or {}).get("ensemble") or {}
    accuracy = float(ens_metrics.get("accuracy", 0.0))
    f1_macro = float(ens_metrics.get("f1_macro", 0.0))
    fpr = float(ens_metrics.get("false_positive_rate", 1.0))

    failures: list[str] = []
    if accuracy < min_accuracy:
        failures.append(f"accuracy {accuracy:.4f} < min_accuracy {min_accuracy:.4f}")
    if f1_macro < min_f1_macro:
        failures.append(f"f1_macro {f1_macro:.4f} < min_f1_macro {min_f1_macro:.4f}")
    if fpr > max_fpr:
        failures.append(f"false_positive_rate {fpr:.4f} > max_fpr {max_fpr:.4f}")

    # Smoke-test inference contract
    preds = predict_events(
        [
            {
                "Destination Port": 80,
                "Flow Duration": 4500,
                "Total Fwd Packets": 200,
                "Total Backward Packets": 1,
                "Total Length of Fwd Packets": 24000,
                "Total Length of Bwd Packets": 80,
                "SYN Flag Count": 1,
                "ACK Flag Count": 0,
            }
        ],
        bundle_dir=bundle.bundle_dir,
    )
    if not preds or not (0.0 <= preds[0]["confidence"] <= 1.0):
        failures.append("smoke inference failed to produce valid confidence in [0, 1]")

    passed = len(failures) == 0
    return {
        "passed": passed,
        "version_tag": bundle.version_tag,
        "bundle_dir": str(bundle.bundle_dir),
        "metrics": {
            "accuracy": accuracy,
            "f1_macro": f1_macro,
            "false_positive_rate": fpr,
        },
        "thresholds": {
            "min_accuracy": min_accuracy,
            "min_f1_macro": min_f1_macro,
            "max_fpr": max_fpr,
        },
        "failures": failures,
    }


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Validate trained SOC ML model bundle.")
    parser.add_argument("--bundle-dir", type=Path, default=None)
    parser.add_argument("--min-accuracy", type=float, default=0.85)
    parser.add_argument("--min-f1", type=float, default=0.85)
    parser.add_argument("--max-fpr", type=float, default=0.05)
    return parser.parse_args()


if __name__ == "__main__":
    args = _parse_args()
    result = validate_model_bundle(
        bundle_dir=args.bundle_dir,
        min_accuracy=args.min_accuracy,
        min_f1_macro=args.min_f1,
        max_fpr=args.max_fpr,
    )
    print(result)
    if not result["passed"]:
        sys.exit(1)
