"""MLOps data drift monitoring using Population Stability Index (PSI) and KS test."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import numpy as np
import pandas as pd
from scipy.stats import ks_2samp

from app.ml.preprocessing import CICPreprocessor


def compute_psi(expected_props: list[float], bin_edges: list[float], actual_values: np.ndarray) -> float:
    """Compute Population Stability Index between train reference bins and incoming data."""
    if len(bin_edges) < 3 or len(expected_props) < 2 or len(actual_values) == 0:
        return 0.0

    edges = np.array(bin_edges, dtype=np.float64)
    # Widen outer edges to capture out-of-range incoming values
    edges[0] = min(edges[0], float(actual_values.min()) - 1e-6)
    edges[-1] = max(edges[-1], float(actual_values.max()) + 1e-6)

    actual_counts, _ = np.histogram(actual_values, bins=edges)
    actual_props = np.clip(actual_counts / max(actual_counts.sum(), 1), 1e-6, 1.0)
    actual_props = actual_props / actual_props.sum()

    exp = np.clip(np.array(expected_props, dtype=np.float64), 1e-6, 1.0)
    exp = exp / exp.sum()

    psi = float(np.sum((actual_props - exp) * np.log(actual_props / exp)))
    return round(max(psi, 0.0), 6)


def detect_data_drift(
    incoming_records: list[dict[str, Any]] | pd.DataFrame,
    preprocessor: CICPreprocessor,
    psi_moderate_threshold: float = 0.1,
    psi_high_threshold: float = 0.2,
    ks_alpha: float = 0.01,
) -> dict[str, Any]:
    """Compare incoming network flow data against the saved training reference baseline."""
    df = incoming_records if isinstance(incoming_records, pd.DataFrame) else pd.DataFrame(incoming_records)
    if len(df) == 0:
        return {
            "checked_at": datetime.now(UTC).isoformat(),
            "sample_size": 0,
            "overall_status": "insufficient_data",
            "drift_ratio": 0.0,
            "drifted_features": [],
            "features": {},
            "recommendation": "Provide at least 10 flow events to compute drift.",
        }

    aligned = preprocessor._align_and_impute(df)
    feature_results: dict[str, dict[str, Any]] = {}
    drifted_features: list[str] = []

    for col in preprocessor.feature_columns:
        ref = preprocessor.reference_stats.get(col)
        if not ref:
            continue

        actual = aligned[col].to_numpy(dtype=np.float64)
        psi = compute_psi(ref["bin_proportions"], ref["bin_edges"], actual)

        ref_sample = np.array(ref.get("sample", []), dtype=np.float64)
        if len(ref_sample) >= 10 and len(actual) >= 10:
            ks_stat, ks_p = ks_2samp(ref_sample, actual)
            ks_stat_val = round(float(ks_stat), 5)
            ks_p_val = round(float(ks_p), 6)
        else:
            ks_stat_val = None
            ks_p_val = None

        if psi >= psi_high_threshold:
            status = "significant_drift"
            drifted_features.append(col)
        elif psi >= psi_moderate_threshold or (ks_p_val is not None and ks_p_val < ks_alpha):
            status = "moderate_drift"
        else:
            status = "stable"

        feature_results[col] = {
            "psi": psi,
            "ks_statistic": ks_stat_val,
            "ks_p_value": ks_p_val,
            "status": status,
            "train_mean": round(float(ref["mean"]), 4),
            "incoming_mean": round(float(actual.mean()), 4),
        }

    total_checked = max(len(feature_results), 1)
    drift_ratio = len(drifted_features) / total_checked

    if drift_ratio >= 0.25 or len(drifted_features) >= 5:
        overall = "significant_drift"
        recommendation = "Retraining recommended: incoming traffic distribution shifted significantly."
    elif drifted_features or any(v["status"] == "moderate_drift" for v in feature_results.values()):
        overall = "moderate_drift"
        recommendation = "Monitor closely and collect analyst feedback on recent alerts."
    else:
        overall = "stable"
        recommendation = "Feature distributions match the training baseline."

    return {
        "checked_at": datetime.now(UTC).isoformat(),
        "sample_size": len(df),
        "overall_status": overall,
        "drift_ratio": round(drift_ratio, 4),
        "drifted_features": drifted_features,
        "features": feature_results,
        "recommendation": recommendation,
    }
