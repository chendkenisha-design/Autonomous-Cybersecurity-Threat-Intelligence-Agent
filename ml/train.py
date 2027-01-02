"""Train Random Forest, XGBoost, and Isolation Forest on CIC-IDS2017 with MLflow tracking.

CLI usage (from autonomous-soc-agent/backend):
    python -m app.ml.train --data-dir ../data/raw/cicids2017 --mode multiclass --max-rows 200000
"""

from __future__ import annotations

import argparse
import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import joblib
import mlflow
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier

from app.core.config import settings
from app.ml.evaluate import (
    evaluate_anomaly_detector,
    evaluate_classifier,
    plot_confusion_matrix,
    plot_model_comparison,
    save_json_report,
)
from app.ml.preprocessing import CICPreprocessor, load_cicids2017_csvs, split_dataset

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)


def calibrate_anomaly_scores(raw_scores: np.ndarray, p_low: float, p_high: float) -> np.ndarray:
    """Convert IsolationForest decision_function outputs to [0, 1] (higher = more anomalous)."""
    span = max(p_high - p_low, 1e-6)
    normalized = (p_high - raw_scores) / span
    return np.clip(normalized, 0.0, 1.0)


def _register_models_in_db(
    version_tag: str,
    bundle_dir: Path,
    metadata: dict[str, Any],
    mlflow_run_id: str | None,
) -> None:
    """Persist trained model metadata into the `model_versions` DB table."""
    from sqlalchemy import update

    from app.db.models import ModelVersion
    from app.db.session import SessionLocal, init_db

    init_db()
    with SessionLocal() as db:
        # Deactivate prior versions of these types so the latest validated bundle is active
        db.execute(
            update(ModelVersion)
            .where(ModelVersion.model_type.in_(["random_forest", "xgboost", "isolation_forest", "ensemble"]))
            .values(is_active=False)
        )

        entries = [
            ("random_forest", "CIC-IDS2017 Random Forest", metadata["test_metrics"]["random_forest"]),
            ("xgboost", "CIC-IDS2017 XGBoost", metadata["test_metrics"]["xgboost"]),
            ("isolation_forest", "CIC-IDS2017 Isolation Forest", metadata["test_metrics"]["isolation_forest"]),
            ("ensemble", "CIC-IDS2017 SOC Ensemble", metadata["test_metrics"]["ensemble"]),
        ]
        for model_type, display_name, metrics in entries:
            # Strip large confusion matrix array? Keep compact JSON safely
            db.add(
                ModelVersion(
                    name=display_name,
                    version=f"{model_type}-{version_tag}",
                    model_type=model_type,
                    dataset_version=metadata.get("dataset_version", "cicids2017"),
                    mlflow_run_id=mlflow_run_id,
                    artifact_path=str(bundle_dir.as_posix()),
                    metrics_json=metrics,
                    feature_columns_json=metadata["feature_columns"],
                    status="active",
                    is_active=True,
                )
            )
        db.commit()
    logger.info("Registered 4 active model_versions entries in database (tag=%s).", version_tag)


def train_pipeline(
    data_dir: Path,
    output_dir: Path | None = None,
    reports_dir: Path | None = None,
    mode: Literal["multiclass", "binary"] = "multiclass",
    max_rows: int | None = None,
    version_tag: str | None = None,
    n_estimators: int = 200,
    random_state: int = 42,
    dataset_version: str = "cicids2017-v1",
    mlflow_tracking_uri: str | None = None,
    register_db: bool = True,
) -> dict[str, Any]:
    """Run the full leakage-free training, evaluation, MLflow logging, and bundling pipeline."""
    tag = version_tag or datetime.now(UTC).strftime("v%Y%m%d_%H%M%S")
    models_root = output_dir or settings.resolve_path("./artifacts/models")
    bundle_dir = models_root / tag
    bundle_dir.mkdir(parents=True, exist_ok=True)
    eval_dir = (reports_dir or settings.resolve_path("./artifacts/reports")) / tag
    eval_dir.mkdir(parents=True, exist_ok=True)

    # 1. Load & deduplicate raw dataset
    X_raw, y_raw = load_cicids2017_csvs(
        data_dir=data_dir,
        mode=mode,
        max_rows=max_rows,
        random_state=random_state,
    )
    logger.info("Loaded %d deduplicated rows across classes: %s", len(X_raw), y_raw.value_counts().to_dict())

    # 2. Split FIRST (anti-leakage guarantee)
    splits = split_dataset(X_raw, y_raw, val_size=0.15, test_size=0.15, random_state=random_state)

    # 3. Fit preprocessor strictly on TRAIN ONLY
    preprocessor = CICPreprocessor().fit(splits.X_train, splits.y_train)
    X_train_unscaled = preprocessor.transform_unscaled(splits.X_train)
    X_val_unscaled = preprocessor.transform_unscaled(splits.X_val)
    X_test_unscaled = preprocessor.transform_unscaled(splits.X_test)

    X_train_scaled = preprocessor.transform_scaled(splits.X_train)
    X_test_scaled = preprocessor.transform_scaled(splits.X_test)

    y_train = preprocessor.encode_labels(splits.y_train)
    y_val = preprocessor.encode_labels(splits.y_val)
    y_test = preprocessor.encode_labels(splits.y_test)
    class_names = preprocessor.classes
    num_classes = len(class_names)

    # 4. Configure MLflow tracking
    tracking_uri = mlflow_tracking_uri or settings.MLFLOW_TRACKING_URI
    mlflow.set_tracking_uri(tracking_uri)
    mlflow.set_experiment(settings.MLFLOW_EXPERIMENT_NAME)

    with mlflow.start_run(run_name=f"soc-{mode}-{tag}") as run:
        mlflow_run_id = run.info.run_id
        mlflow.log_params(
            {
                "version_tag": tag,
                "mode": mode,
                "dataset_version": dataset_version,
                "n_train": len(X_train_unscaled),
                "n_val": len(X_val_unscaled),
                "n_test": len(X_test_unscaled),
                "n_features": len(preprocessor.feature_columns),
                "n_classes": num_classes,
                "n_estimators": n_estimators,
                "random_state": random_state,
            }
        )

        # --- Model A: Random Forest ---
        logger.info("Training Random Forest classifier...")
        rf_model = RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=24,
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            n_jobs=-1,
            random_state=random_state,
        )
        rf_model.fit(X_train_unscaled, y_train)
        rf_test_proba = rf_model.predict_proba(X_test_unscaled)
        rf_test_pred = rf_test_proba.argmax(axis=1)
        rf_metrics = evaluate_classifier(y_test, rf_test_pred, class_names, rf_test_proba)

        # --- Model B: XGBoost ---
        logger.info("Training XGBoost classifier...")
        sample_weights = compute_sample_weight(class_weight="balanced", y=y_train)
        xgb_kwargs: dict[str, Any] = {
            "n_estimators": n_estimators,
            "max_depth": 6,
            "learning_rate": 0.1,
            "subsample": 0.85,
            "colsample_bytree": 0.85,
            "tree_method": "hist",
            "random_state": random_state,
            "n_jobs": -1,
            "eval_metric": "logloss" if num_classes == 2 else "mlogloss",
        }
        if num_classes == 2:
            xgb_kwargs["objective"] = "binary:logistic"
        else:
            xgb_kwargs["objective"] = "multi:softprob"
            xgb_kwargs["num_class"] = num_classes

        xgb_model = XGBClassifier(**xgb_kwargs)
        xgb_model.fit(
            X_train_unscaled,
            y_train,
            sample_weight=sample_weights,
            eval_set=[(X_val_unscaled, y_val)],
            verbose=False,
        )
        xgb_test_proba = xgb_model.predict_proba(X_test_unscaled)
        xgb_test_pred = xgb_test_proba.argmax(axis=1)
        xgb_metrics = evaluate_classifier(y_test, xgb_test_pred, class_names, xgb_test_proba)

        # --- Model C: Soft-voting RF + XGB Ensemble ---
        ens_test_proba = (0.4 * rf_test_proba) + (0.6 * xgb_test_proba)
        ens_test_pred = ens_test_proba.argmax(axis=1)
        ens_metrics = evaluate_classifier(y_test, ens_test_pred, class_names, ens_test_proba)

        # --- Model D: Isolation Forest (trained on BENIGN train rows only!) ---
        logger.info("Training Isolation Forest anomaly detector on BENIGN training baseline...")
        benign_mask = (splits.y_train.values == "BENIGN")
        X_if_train = X_train_scaled[benign_mask] if benign_mask.sum() >= 20 else X_train_scaled
        if_model = IsolationForest(
            n_estimators=150,
            contamination=0.05,
            random_state=random_state,
            n_jobs=-1,
        )
        if_model.fit(X_if_train)
        train_decision = if_model.decision_function(X_if_train)
        if_p_low = float(np.quantile(train_decision, 0.01))
        if_p_high = float(np.quantile(train_decision, 0.99))

        test_decision = if_model.decision_function(X_test_scaled)
        test_if_pred = if_model.predict(X_test_scaled)
        test_anomaly_scores = calibrate_anomaly_scores(test_decision, if_p_low, if_p_high)
        if_metrics = evaluate_anomaly_detector(
            splits.y_test.tolist(), test_if_pred, test_anomaly_scores
        )

        # Log key metrics to MLflow
        for prefix, m in [
            ("rf", rf_metrics),
            ("xgb", xgb_metrics),
            ("ensemble", ens_metrics),
            ("if", if_metrics),
        ]:
            for key in ("accuracy", "f1_macro", "f1", "precision_macro", "recall_macro", "false_positive_rate", "roc_auc"):
                if key in m and m[key] is not None:
                    mlflow.log_metric(f"{prefix}_{key}", float(m[key]))

        # Save plots & JSON evaluation reports
        rf_cm_path = plot_confusion_matrix(
            rf_metrics["confusion_matrix"], class_names, "Random Forest Confusion Matrix", eval_dir / "cm_rf.png"
        )
        xgb_cm_path = plot_confusion_matrix(
            xgb_metrics["confusion_matrix"], class_names, "XGBoost Confusion Matrix", eval_dir / "cm_xgb.png"
        )
        ens_cm_path = plot_confusion_matrix(
            ens_metrics["confusion_matrix"], class_names, "Ensemble Confusion Matrix", eval_dir / "cm_ensemble.png"
        )
        comparison_plot = plot_model_comparison(
            {
                "Random Forest": rf_metrics,
                "XGBoost": xgb_metrics,
                "Ensemble": ens_metrics,
                "Isolation Forest": if_metrics,
            },
            eval_dir / "model_comparison.png",
        )

        # Save feature importances (combined RF + XGB) for fast local explanations
        rf_imp = np.asarray(rf_model.feature_importances_, dtype=np.float64)
        xgb_imp = np.asarray(xgb_model.feature_importances_, dtype=np.float64)
        combined_imp = (0.4 * rf_imp) + (0.6 * xgb_imp)
        feature_importances = {
            col: round(float(score), 6)
            for col, score in zip(preprocessor.feature_columns, combined_imp, strict=True)
        }

        metadata: dict[str, Any] = {
            "version_tag": tag,
            "mode": mode,
            "dataset_version": dataset_version,
            "created_at": datetime.now(UTC).isoformat(),
            "mlflow_run_id": mlflow_run_id,
            "class_names": class_names,
            "feature_columns": preprocessor.feature_columns,
            "feature_importances": feature_importances,
            "if_calibration": {"p_low": if_p_low, "p_high": if_p_high},
            "split_sizes": {
                "train": len(X_train_unscaled),
                "val": len(X_val_unscaled),
                "test": len(X_test_unscaled),
            },
            "test_metrics": {
                "random_forest": rf_metrics,
                "xgboost": xgb_metrics,
                "ensemble": ens_metrics,
                "isolation_forest": if_metrics,
            },
        }

        # Persist model artifacts
        joblib.dump(preprocessor, bundle_dir / "preprocessor.joblib")
        joblib.dump(rf_model, bundle_dir / "random_forest.joblib")
        joblib.dump(xgb_model, bundle_dir / "xgboost.joblib")
        joblib.dump(if_model, bundle_dir / "isolation_forest.joblib")
        (bundle_dir / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")

        # Write a `latest.json` pointer so inference always finds the newest active bundle
        models_root.mkdir(parents=True, exist_ok=True)
        (models_root / "latest.json").write_text(
            json.dumps({"version_tag": tag, "bundle_dir": str(bundle_dir.resolve())}, indent=2),
            encoding="utf-8",
        )

        # Save JSON summary report & log artifacts to MLflow
        metrics_json_path = save_json_report(metadata["test_metrics"], eval_dir / "metrics.json")
        for artifact_file in (rf_cm_path, xgb_cm_path, ens_cm_path, comparison_plot, metrics_json_path):
            mlflow.log_artifact(str(artifact_file))

    if register_db:
        _register_models_in_db(tag, bundle_dir, metadata, mlflow_run_id)

    logger.info(
        "Training complete (%s) | XGB F1=%.4f FPR=%.4f | RF F1=%.4f FPR=%.4f | IF ROC-AUC=%s",
        tag,
        xgb_metrics["f1_macro"],
        xgb_metrics["false_positive_rate"],
        rf_metrics["f1_macro"],
        rf_metrics["false_positive_rate"],
        if_metrics["roc_auc"],
    )
    return metadata


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Train SOC ML models on CIC-IDS2017.")
    parser.add_argument("--data-dir", type=Path, required=True, help="Directory with CSV files.")
    parser.add_argument("--mode", choices=("multiclass", "binary"), default="multiclass")
    parser.add_argument("--max-rows", type=int, default=None, help="Optional stratified row cap.")
    parser.add_argument("--n-estimators", type=int, default=200)
    parser.add_argument("--version-tag", type=str, default=None)
    parser.add_argument("--dataset-version", type=str, default="cicids2017-v1")
    parser.add_argument("--no-register", action="store_true", help="Skip DB registration.")
    return parser.parse_args()


if __name__ == "__main__":
    args = _parse_args()
    train_pipeline(
        data_dir=args.data_dir,
        mode=args.mode,
        max_rows=args.max_rows,
        n_estimators=args.n_estimators,
        version_tag=args.version_tag,
        dataset_version=args.dataset_version,
        register_db=not args.no_register,
    )
