"""Model evaluation metrics, false-positive rate, confusion matrices, and plots."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import matplotlib
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

# Use headless Agg backend so plotting works cleanly on servers and CI
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402


def compute_binary_fpr(y_true_labels: list[str], y_pred_labels: list[str]) -> dict[str, float]:
    """Compute binary SOC detection metrics treating anything != BENIGN as attack."""
    y_true_bin = np.array([0 if lbl == "BENIGN" else 1 for lbl in y_true_labels])
    y_pred_bin = np.array([0 if lbl == "BENIGN" else 1 for lbl in y_pred_labels])

    tp = int(((y_true_bin == 1) & (y_pred_bin == 1)).sum())
    tn = int(((y_true_bin == 0) & (y_pred_bin == 0)).sum())
    fp = int(((y_true_bin == 0) & (y_pred_bin == 1)).sum())
    fn = int(((y_true_bin == 1) & (y_pred_bin == 0)).sum())

    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    tpr = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    return {
        "false_positive_rate": round(float(fpr), 6),
        "detection_rate_tpr": round(float(tpr), 6),
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
    }


def evaluate_classifier(
    y_true_encoded: np.ndarray,
    y_pred_encoded: np.ndarray,
    class_names: list[str],
    y_proba: np.ndarray | None = None,
) -> dict[str, Any]:
    """Compute accuracy, precision, recall, F1, FPR, ROC-AUC, and confusion matrix."""
    y_true_labels = [class_names[i] for i in y_true_encoded]
    y_pred_labels = [class_names[i] for i in y_pred_encoded]

    metrics: dict[str, Any] = {
        "accuracy": round(float(accuracy_score(y_true_encoded, y_pred_encoded)), 6),
        "precision_macro": round(
            float(precision_score(y_true_encoded, y_pred_encoded, average="macro", zero_division=0)),
            6,
        ),
        "recall_macro": round(
            float(recall_score(y_true_encoded, y_pred_encoded, average="macro", zero_division=0)),
            6,
        ),
        "f1_macro": round(
            float(f1_score(y_true_encoded, y_pred_encoded, average="macro", zero_division=0)),
            6,
        ),
        "precision_weighted": round(
            float(
                precision_score(y_true_encoded, y_pred_encoded, average="weighted", zero_division=0)
            ),
            6,
        ),
        "recall_weighted": round(
            float(recall_score(y_true_encoded, y_pred_encoded, average="weighted", zero_division=0)),
            6,
        ),
        "f1_weighted": round(
            float(f1_score(y_true_encoded, y_pred_encoded, average="weighted", zero_division=0)),
            6,
        ),
    }

    metrics.update(compute_binary_fpr(y_true_labels, y_pred_labels))

    # ROC-AUC when probabilities cover all present classes
    if y_proba is not None and len(np.unique(y_true_encoded)) >= 2:
        try:
            if len(class_names) == 2:
                metrics["roc_auc"] = round(
                    float(roc_auc_score(y_true_encoded, y_proba[:, 1])), 6
                )
            else:
                metrics["roc_auc"] = round(
                    float(
                        roc_auc_score(
                            y_true_encoded,
                            y_proba,
                            multi_class="ovr",
                            average="macro",
                            labels=list(range(len(class_names))),
                        )
                    ),
                    6,
                )
        except ValueError:
            metrics["roc_auc"] = None
    else:
        metrics["roc_auc"] = None

    cm = confusion_matrix(
        y_true_encoded,
        y_pred_encoded,
        labels=list(range(len(class_names))),
    )
    metrics["confusion_matrix"] = cm.tolist()
    metrics["class_names"] = class_names
    return metrics


def evaluate_anomaly_detector(
    y_true_labels: list[str],
    anomaly_preds: np.ndarray,
    anomaly_scores: np.ndarray,
) -> dict[str, Any]:
    """Evaluate Isolation Forest against binary ground truth (BENIGN=0, ATTACK=1).

    Args:
        y_true_labels: Ground-truth class names.
        anomaly_preds: IsolationForest output (+1 normal, -1 anomaly).
        anomaly_scores: Normalized anomaly scores in [0, 1] (higher = more anomalous).
    """
    y_true_bin = np.array([0 if lbl == "BENIGN" else 1 for lbl in y_true_labels])
    y_pred_bin = np.array([1 if pred == -1 else 0 for pred in anomaly_preds])

    tp = int(((y_true_bin == 1) & (y_pred_bin == 1)).sum())
    tn = int(((y_true_bin == 0) & (y_pred_bin == 0)).sum())
    fp = int(((y_true_bin == 0) & (y_pred_bin == 1)).sum())
    fn = int(((y_true_bin == 1) & (y_pred_bin == 0)).sum())

    metrics: dict[str, Any] = {
        "accuracy": round(float(accuracy_score(y_true_bin, y_pred_bin)), 6),
        "precision": round(float(precision_score(y_true_bin, y_pred_bin, zero_division=0)), 6),
        "recall": round(float(recall_score(y_true_bin, y_pred_bin, zero_division=0)), 6),
        "f1": round(float(f1_score(y_true_bin, y_pred_bin, zero_division=0)), 6),
        "false_positive_rate": round(float(fp / (fp + tn) if (fp + tn) > 0 else 0.0), 6),
        "detection_rate_tpr": round(float(tp / (tp + fn) if (tp + fn) > 0 else 0.0), 6),
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
    }
    if len(np.unique(y_true_bin)) >= 2:
        metrics["roc_auc"] = round(float(roc_auc_score(y_true_bin, anomaly_scores)), 6)
    else:
        metrics["roc_auc"] = None
    return metrics


def plot_confusion_matrix(
    cm: list[list[int]],
    class_names: list[str],
    title: str,
    output_path: Path,
) -> Path:
    """Save a clean dark-themed confusion matrix heatmap PNG."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    matrix = np.array(cm)

    fig, ax = plt.subplots(figsize=(7, 5.5), facecolor="#0f172a")
    ax.set_facecolor("#0f172a")
    im = ax.imshow(matrix, interpolation="nearest", cmap="Blues")

    cbar = fig.colorbar(im, ax=ax)
    cbar.ax.yaxis.set_tick_params(color="#cbd5e1")
    plt.setp(cbar.ax.get_yticklabels(), color="#cbd5e1")

    ax.set_xticks(range(len(class_names)))
    ax.set_yticks(range(len(class_names)))
    ax.set_xticklabels(class_names, rotation=35, ha="right", color="#e2e8f0")
    ax.set_yticklabels(class_names, color="#e2e8f0")
    ax.set_xlabel("Predicted Label", color="#e2e8f0")
    ax.set_ylabel("True Label", color="#e2e8f0")
    ax.set_title(title, color="#f8fafc", fontsize=12, pad=12)

    thresh = matrix.max() / 2.0 if matrix.size > 0 else 0.0
    for i in range(matrix.shape[0]):
        for j in range(matrix.shape[1]):
            ax.text(
                j,
                i,
                f"{matrix[i, j]}",
                ha="center",
                va="center",
                color="white" if matrix[i, j] > thresh else "#0f172a",
                fontsize=9,
            )

    fig.tight_layout()
    fig.savefig(output_path, dpi=150, facecolor="#0f172a")
    plt.close(fig)
    return output_path


def plot_model_comparison(comparison: dict[str, dict[str, Any]], output_path: Path) -> Path:
    """Save a side-by-side dark-theme comparison bar chart for RF, XGBoost, and IF."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    models = list(comparison.keys())
    metric_keys = ["accuracy", "f1", "false_positive_rate"]
    labels = ["Accuracy", "F1 Score", "False Positive Rate"]

    x = np.arange(len(models))
    width = 0.25

    fig, ax = plt.subplots(figsize=(8, 4.8), facecolor="#0f172a")
    ax.set_facecolor("#1e293b")
    colors = ["#38bdf8", "#22c55e", "#f43f5e"]

    for idx, (key, label, color) in enumerate(zip(metric_keys, labels, colors, strict=True)):
        values = []
        for m in models:
            m_data = comparison[m]
            val = m_data.get(key)
            if val is None and key == "f1":
                val = m_data.get("f1_macro", 0.0)
            values.append(float(val or 0.0))
        ax.bar(x + (idx - 1) * width, values, width, label=label, color=color)

    ax.set_xticks(x)
    ax.set_xticklabels(models, color="#e2e8f0")
    ax.set_ylim(0, 1.08)
    ax.set_ylabel("Score", color="#e2e8f0")
    ax.set_title("Model Comparison (Test Split)", color="#f8fafc", fontsize=12)
    ax.tick_params(colors="#cbd5e1")
    ax.legend(facecolor="#0f172a", edgecolor="#334155", labelcolor="#e2e8f0")
    ax.grid(axis="y", color="#334155", linestyle="--", alpha=0.5)

    fig.tight_layout()
    fig.savefig(output_path, dpi=150, facecolor="#0f172a")
    plt.close(fig)
    return output_path


def save_json_report(payload: dict[str, Any], output_path: Path) -> Path:
    """Persist evaluation metrics JSON cleanly."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return output_path
