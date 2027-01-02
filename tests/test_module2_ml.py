"""Module 2 verification tests: leakage prevention, training, MLflow, inference & drift."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from app.ml.drift import detect_data_drift
from app.ml.predict import predict_events
from app.ml.preprocessing import (
    CICPreprocessor,
    clean_column_names,
    engineer_flow_features,
    load_cicids2017_csvs,
    normalize_label,
    split_dataset,
)
from app.ml.train import train_pipeline


def _make_sample_csv(tmp_path: Path, n_per_class: int = 45) -> Path:
    """Create a tiny synthetic CIC-IDS2017-style CSV with spaces, duplicates, and infs."""
    rng = np.random.default_rng(123)
    rows = []
    specs = {
        "BENIGN": (443, 60000, 8, 7, 900, 1200, 0, 1, 0),
        "DDoS": (80, 5000, 200, 1, 24000, 100, 1, 0, 0),
        "PortScan": (22, 120, 2, 1, 80, 40, 1, 0, 1),
        "Web Attack \ufffd XSS": (8080, 25000, 20, 18, 4500, 3200, 0, 1, 0),
    }
    for label, (port, dur, fp, bp, fl, bl, syn, ack, rst) in specs.items():
        for i in range(n_per_class):
            rows.append(
                {
                    "Flow ID": f"10.0.0.1-10.0.0.2-{port}-{i}",
                    " Destination Port": port,
                    " Flow Duration": max(dur + rng.normal(0, dur * 0.15), 10.0),
                    " Total Fwd Packets": max(int(fp + rng.normal(0, max(fp * 0.1, 1))), 1),
                    " Total Backward Packets": max(int(bp + rng.normal(0, max(bp * 0.1, 0.5))), 0),
                    "Total Length of Fwd Packets": max(fl + rng.normal(0, fl * 0.1), 1.0),
                    " Total Length of Bwd Packets": max(bl + rng.normal(0, max(bl * 0.1, 1)), 0.0),
                    "Flow Bytes/s": np.inf if i == 0 else max((fl + bl) / (dur / 1e6 + 1e-3), 0.0),
                    " Flow Packets/s": max((fp + bp) / (dur / 1e6 + 1e-3), 0.0),
                    " SYN Flag Count": syn,
                    " ACK Flag Count": ack,
                    " RST Flag Count": rst,
                    "Constant Zero Col": 0.0,
                    " Label": label,
                }
            )
    # Inject exact duplicate row to confirm deduplication before split
    rows.append(dict(rows[1]))
    data_dir = tmp_path / "csvs"
    data_dir.mkdir()
    pd.DataFrame(rows).to_csv(data_dir / "sample.csv", index=False)
    return data_dir


def test_label_normalization_and_column_cleanup() -> None:
    assert normalize_label("BENIGN") == "BENIGN"
    assert normalize_label("Web Attack \ufffd Brute Force") == "WebAttack"
    assert normalize_label("FTP-Patator") == "BruteForce"
    assert normalize_label("DDoS", mode="binary") == "ATTACK"
    assert normalize_label("BENIGN", mode="binary") == "BENIGN"

    df = pd.DataFrame([[1, 2, 3]], columns=[" Flow Duration ", "Fwd Header Length", "Fwd Header Length"])
    cleaned = clean_column_names(df)
    assert list(cleaned.columns) == ["Flow Duration", "Fwd Header Length"]


def test_preprocessing_prevents_data_leakage(tmp_path: Path) -> None:
    data_dir = _make_sample_csv(tmp_path)
    X, y = load_cicids2017_csvs(data_dir, mode="multiclass")

    # Identifier column must be dropped, duplicate removed, engineered features added
    assert "Flow ID" not in X.columns
    assert "Fwd_Bytes_Per_Packet" in X.columns
    assert not np.isinf(X.to_numpy(dtype=np.float64)).any()
    assert len(X) == 180  # 4 * 45 unique rows (1 duplicate dropped)

    splits = split_dataset(X, y, val_size=0.15, test_size=0.15, random_state=42)
    assert len(splits.X_train) + len(splits.X_val) + len(splits.X_test) == len(X)

    # Confirm test extreme values DO NOT shift scaler mean (train-only fit)
    prep = CICPreprocessor().fit(splits.X_train, splits.y_train)
    assert "Constant Zero Col" not in prep.feature_columns

    extreme_test = splits.X_test.copy()
    extreme_test["Flow Duration"] = 1e12
    prep_after = CICPreprocessor().fit(splits.X_train, splits.y_train)
    assert prep.reference_stats["Flow Duration"]["mean"] == pytest.approx(
        prep_after.reference_stats["Flow Duration"]["mean"]
    )
    # Transformed matrix must remain finite even with NaN/inf inputs
    extreme_test = extreme_test.astype(float)
    extreme_test.iloc[0, 0] = np.inf
    mat = prep.transform_scaled(extreme_test)
    assert np.isfinite(mat).all()


def test_engineer_flow_features_safe() -> None:
    df = pd.DataFrame(
        {
            "Total Fwd Packets": [10, 0],
            "Total Backward Packets": [5, 0],
            "Total Length of Fwd Packets": [1000, 0],
            "Total Length of Bwd Packets": [500, 0],
            "Flow Duration": [100000, 0],
            "SYN Flag Count": [1, 0],
            "ACK Flag Count": [0, 0],
        }
    )
    out = engineer_flow_features(df)
    assert np.isfinite(out.to_numpy(dtype=np.float64)).all()
    assert "SYN_ACK_Ratio" in out.columns


def test_train_predict_and_drift_end_to_end(tmp_path: Path) -> None:
    data_dir = _make_sample_csv(tmp_path, n_per_class=50)
    models_dir = tmp_path / "models"
    reports_dir = tmp_path / "reports"
    mlflow_db = tmp_path / "mlflow_test.db"

    metadata = train_pipeline(
        data_dir=data_dir,
        output_dir=models_dir,
        reports_dir=reports_dir,
        mode="multiclass",
        version_tag="test-v1",
        n_estimators=25,
        mlflow_tracking_uri=f"sqlite:///{mlflow_db.as_posix()}",
        register_db=False,
    )

    assert metadata["version_tag"] == "test-v1"
    for model_key in ("random_forest", "xgboost", "ensemble", "isolation_forest"):
        assert model_key in metadata["test_metrics"]
    assert 0.0 <= metadata["test_metrics"]["xgboost"]["false_positive_rate"] <= 1.0
    assert (reports_dir / "test-v1" / "cm_xgb.png").exists()
    assert (reports_dir / "test-v1" / "model_comparison.png").exists()

    # Run inference on a DDoS-like event and a benign-like event
    bundle_dir = models_dir / "test-v1"
    preds = predict_events(
        [
            {
                "Destination Port": 80,
                "Flow Duration": 4800,
                "Total Fwd Packets": 210,
                "Total Backward Packets": 1,
                "Total Length of Fwd Packets": 25000,
                "Total Length of Bwd Packets": 90,
                "Flow Bytes/s": 5000000,
                "Flow Packets/s": 40000,
                "SYN Flag Count": 1,
                "ACK Flag Count": 0,
                "RST Flag Count": 0,
            },
            {
                "Destination Port": 443,
                "Flow Duration": 60000,
                "Total Fwd Packets": 8,
                "Total Backward Packets": 7,
                "Total Length of Fwd Packets": 900,
                "Total Length of Bwd Packets": 1200,
                "Flow Bytes/s": 35000,
                "Flow Packets/s": 250,
                "SYN Flag Count": 0,
                "ACK Flag Count": 1,
                "RST Flag Count": 0,
            },
        ],
        bundle_dir=bundle_dir,
    )
    assert len(preds) == 2
    assert preds[0]["predicted_label"] == "DDoS"
    assert preds[0]["is_malicious"] is True
    assert 0.0 <= preds[0]["confidence"] <= 1.0
    assert 0.0 <= preds[0]["anomaly_score"] <= 1.0
    assert len(preds[0]["explanation"]["top_features"]) > 0
    assert preds[1]["predicted_label"] == "BENIGN"

    # Drift check: in-distribution should be low/stable; massively shifted should flag significant_drift
    import joblib

    prep: CICPreprocessor = joblib.load(bundle_dir / "preprocessor.joblib")
    X_raw, _ = load_cicids2017_csvs(data_dir, mode="multiclass")
    # Use a shuffled sample (X_raw is ordered by class, so head(60) would be ~83% BENIGN!)
    in_dist = detect_data_drift(X_raw.sample(n=120, random_state=42), prep)
    assert in_dist["overall_status"] in ("stable", "moderate_drift")

    shifted = X_raw.sample(n=60, random_state=42).copy()
    for col in prep.feature_columns:
        if col in shifted.columns:
            shifted[col] = shifted[col] * 50.0 + 10000.0
    out_dist = detect_data_drift(shifted, prep)
    assert out_dist["overall_status"] == "significant_drift"
    assert len(out_dist["drifted_features"]) > 0
