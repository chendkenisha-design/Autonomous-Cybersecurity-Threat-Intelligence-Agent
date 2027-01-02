"""Real-time ML threat inference with feature-deviation explanations."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from app.core.config import settings
from app.ml.preprocessing import CICPreprocessor
from app.ml.train import calibrate_anomaly_scores


@dataclass
class LoadedModelBundle:
    """In-memory container holding the active trained ML artifacts."""

    version_tag: str
    bundle_dir: Path
    preprocessor: CICPreprocessor
    rf_model: Any
    xgb_model: Any
    if_model: Any
    metadata: dict[str, Any]


_cached_bundle: LoadedModelBundle | None = None


def resolve_latest_bundle_dir(models_root: Path | None = None) -> Path:
    """Locate the latest trained model bundle directory."""
    root = models_root or settings.resolve_path("./artifacts/models")
    pointer = root / "latest.json"
    if not pointer.exists():
        raise FileNotFoundError(
            f"No trained model bundle found at {pointer}. Run `python -m app.ml.train` first."
        )
    data = json.loads(pointer.read_text(encoding="utf-8"))
    bundle_dir = Path(data["bundle_dir"])
    if not bundle_dir.exists():
        # Support relative movement of project folder
        candidate = root / data["version_tag"]
        if candidate.exists():
            return candidate
        raise FileNotFoundError(f"Model bundle directory missing: {bundle_dir}")
    return bundle_dir


def load_model_bundle(bundle_dir: Path | None = None, force_reload: bool = False) -> LoadedModelBundle:
    """Load and cache the active RF + XGBoost + Isolation Forest bundle."""
    global _cached_bundle
    if _cached_bundle is not None and not force_reload and bundle_dir is None:
        return _cached_bundle

    target_dir = bundle_dir or resolve_latest_bundle_dir()
    metadata = json.loads((target_dir / "metadata.json").read_text(encoding="utf-8"))
    bundle = LoadedModelBundle(
        version_tag=metadata["version_tag"],
        bundle_dir=target_dir,
        preprocessor=joblib.load(target_dir / "preprocessor.joblib"),
        rf_model=joblib.load(target_dir / "random_forest.joblib"),
        xgb_model=joblib.load(target_dir / "xgboost.joblib"),
        if_model=joblib.load(target_dir / "isolation_forest.joblib"),
        metadata=metadata,
    )
    if bundle_dir is None:
        _cached_bundle = bundle
    return bundle


def explain_sample(
    row_values: np.ndarray,
    bundle: LoadedModelBundle,
    top_k: int = 5,
) -> dict[str, Any]:
    """Explain an individual prediction via benign-baseline z-score × feature importance."""
    feature_cols = bundle.preprocessor.feature_columns
    importances = bundle.metadata.get("feature_importances", {})
    benign_stats = bundle.preprocessor.benign_stats

    contributions: list[dict[str, Any]] = []
    for idx, col in enumerate(feature_cols):
        val = float(row_values[idx])
        stats = benign_stats.get(col, {"mean": 0.0, "std": 1.0})
        mean = float(stats["mean"])
        std = max(float(stats["std"]), 1e-6)
        z_score = (val - mean) / std
        importance = float(importances.get(col, 0.0))
        impact = abs(z_score) * importance
        contributions.append(
            {
                "feature": col,
                "value": round(val, 4),
                "benign_mean": round(mean, 4),
                "z_score": round(z_score, 3),
                "importance": round(importance, 5),
                "impact": round(impact, 5),
                "direction": "above_normal" if z_score >= 0 else "below_normal",
            }
        )

    contributions.sort(key=lambda item: item["impact"], reverse=True)
    return {
        "method": "benign_zscore_x_ensemble_importance",
        "top_features": contributions[:top_k],
    }


def predict_events(
    records: list[dict[str, Any]],
    bundle_dir: Path | None = None,
    anomaly_flag_threshold: float = 0.7,
) -> list[dict[str, Any]]:
    """Run RF, XGBoost, ensemble consensus, and Isolation Forest on normalized flow dicts."""
    if not records:
        return []

    bundle = load_model_bundle(bundle_dir=bundle_dir)
    df = pd.DataFrame(records)
    X_unscaled = bundle.preprocessor.transform_unscaled(df)
    X_scaled = bundle.preprocessor.transform_scaled(df)
    class_names = bundle.preprocessor.classes

    rf_proba = bundle.rf_model.predict_proba(X_unscaled)
    xgb_proba = bundle.xgb_model.predict_proba(X_unscaled)
    ens_proba = (0.4 * rf_proba) + (0.6 * xgb_proba)

    if_preds = bundle.if_model.predict(X_scaled)
    if_raw_scores = bundle.if_model.decision_function(X_scaled)
    cal = bundle.metadata["if_calibration"]
    anomaly_scores = calibrate_anomaly_scores(if_raw_scores, cal["p_low"], cal["p_high"])

    results: list[dict[str, Any]] = []
    for i in range(len(records)):
        rf_idx = int(rf_proba[i].argmax())
        xgb_idx = int(xgb_proba[i].argmax())
        ens_idx = int(ens_proba[i].argmax())

        pred_label = class_names[ens_idx]
        confidence = float(np.clip(ens_proba[i][ens_idx], 0.0, 1.0))
        anomaly_score = float(np.clip(anomaly_scores[i], 0.0, 1.0))
        is_anomaly = bool(if_preds[i] == -1 or anomaly_score >= anomaly_flag_threshold)
        is_malicious = bool(pred_label != "BENIGN")

        class_probs = {
            cls: round(float(ens_proba[i][j]), 5) for j, cls in enumerate(class_names)
        }
        results.append(
            {
                "model_version_tag": bundle.version_tag,
                "predicted_label": pred_label,
                "is_malicious": is_malicious,
                "confidence": round(confidence, 5),
                "anomaly_score": round(anomaly_score, 5),
                "is_anomaly": is_anomaly,
                "rf_prediction": class_names[rf_idx],
                "xgb_prediction": class_names[xgb_idx],
                "class_probabilities": class_probs,
                "explanation": explain_sample(X_unscaled[i], bundle),
            }
        )
    return results
