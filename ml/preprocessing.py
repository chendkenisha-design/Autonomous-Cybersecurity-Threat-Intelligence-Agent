"""Leakage-free CIC-IDS2017 data loading, cleaning, feature engineering, and splitting.

Anti-leakage rules enforced strictly:
1. Exact duplicate rows are removed BEFORE splitting.
2. Stratified train / validation / test split happens FIRST.
3. Imputation medians, outlier clipping bounds, constant-column filters,
   StandardScaler, LabelEncoder, and drift reference histograms are ALL fit
   exclusively on X_train / y_train.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler

logger = logging.getLogger(__name__)

# Columns that leak lab topology/time rather than describing network behavior
DROP_IDENTIFIER_COLUMNS: frozenset[str] = frozenset(
    {
        "flow id",
        "source ip",
        "src ip",
        "destination ip",
        "dst ip",
        "timestamp",
        "external ip",
        "simillarhttp",
    }
)

# Standard core CIC-IDS2017 flow features used by both training and sample logs
CORE_CIC_FEATURES: tuple[str, ...] = (
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Max",
    "Bwd Packet Length Mean",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Fwd PSH Flags",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "Average Packet Size",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "Active Mean",
    "Idle Mean",
)


def normalize_label(raw_label: Any, mode: Literal["multiclass", "binary"] = "multiclass") -> str:
    """Normalize raw CIC-IDS2017 label strings (handles encoding glitches and dashes)."""
    text = str(raw_label).strip()
    # Replace non-ASCII dashes/replacement characters from latin1 WebAttacks CSV
    text = re.sub(r"[^\x20-\x7E]+", " ", text)
    text = re.sub(r"\s+", " ", text).strip().lower()

    if text == "benign":
        return "BENIGN"

    if mode == "binary":
        return "ATTACK"

    if "ddos" in text:
        return "DDoS"
    if "dos" in text:
        return "DoS"
    if "portscan" in text or "port scan" in text:
        return "PortScan"
    if "web attack" in text or "sql injection" in text or "xss" in text:
        return "WebAttack"
    if "patator" in text or "brute" in text:
        return "BruteForce"
    if "bot" in text:
        return "Bot"
    if "infiltration" in text:
        return "Infiltration"
    if "heartbleed" in text:
        return "Heartbleed"
    return "OtherAttack"


def clean_column_names(df: pd.DataFrame) -> pd.DataFrame:
    """Strip whitespace and remove duplicate columns (e.g., duplicate Fwd Header Length)."""
    df = df.copy()
    cleaned_cols = [re.sub(r"\s+", " ", str(col).strip()) for col in df.columns]
    df.columns = cleaned_cols
    # Keep first occurrence if duplicate column names exist in CIC-IDS2017
    df = df.loc[:, ~df.columns.duplicated()]
    return df


def find_label_column(df: pd.DataFrame) -> str:
    """Locate the target label column regardless of casing."""
    for col in df.columns:
        if col.strip().lower() == "label":
            return col
    raise ValueError("Could not find 'Label' column in dataset.")


def engineer_flow_features(df: pd.DataFrame) -> pd.DataFrame:
    """Create row-wise cybersecurity ratio features (strictly zero cross-row leakage)."""
    out = df.copy()

    fwd_pkts = out.get("Total Fwd Packets")
    bwd_pkts = out.get("Total Backward Packets")
    fwd_len = out.get("Total Length of Fwd Packets")
    bwd_len = out.get("Total Length of Bwd Packets")
    flow_dur = out.get("Flow Duration")
    syn_flags = out.get("SYN Flag Count")
    ack_flags = out.get("ACK Flag Count")

    if fwd_pkts is not None and fwd_len is not None:
        out["Fwd_Bytes_Per_Packet"] = fwd_len / (fwd_pkts.clip(lower=0) + 1.0)
    if fwd_pkts is not None and bwd_pkts is not None:
        out["Fwd_Bwd_Packet_Ratio"] = fwd_pkts / (bwd_pkts.clip(lower=0) + 1.0)
    if fwd_len is not None and bwd_len is not None:
        out["Fwd_Length_Share"] = fwd_len / (fwd_len.clip(lower=0) + bwd_len.clip(lower=0) + 1.0)
    if fwd_pkts is not None and bwd_pkts is not None and flow_dur is not None:
        dur_seconds = flow_dur.clip(lower=0) / 1_000_000.0
        out["Total_Packets_Per_Sec_Safe"] = (fwd_pkts + bwd_pkts) / (dur_seconds + 1e-3)
    if syn_flags is not None and ack_flags is not None:
        out["SYN_ACK_Ratio"] = syn_flags / (ack_flags.clip(lower=0) + 1.0)

    return out.replace([np.inf, -np.inf], np.nan)


def load_cicids2017_csvs(
    data_dir: Path,
    mode: Literal["multiclass", "binary"] = "multiclass",
    max_rows: int | None = None,
    random_state: int = 42,
) -> tuple[pd.DataFrame, pd.Series]:
    """Load and clean one or more CIC-IDS2017 CSV files from a directory.

    Args:
        data_dir: Directory containing `*.csv` files.
        mode: `"multiclass"` or `"binary"`.
        max_rows: Optional stratified cap to keep training fast on laptops.
        random_state: Random seed for reproducible sampling.

    Returns:
        (X_raw_df, y_series) with identifiers dropped, duplicates removed, and infs -> NaN.
    """
    csv_files = sorted(Path(data_dir).glob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(
            f"No CSV files found in {data_dir}. "
            "Place CIC-IDS2017 *.pcap_ISCX.csv files there first."
        )

    frames: list[pd.DataFrame] = []
    for csv_path in csv_files:
        logger.info("Loading CSV: %s", csv_path.name)
        try:
            frame = pd.read_csv(csv_path, encoding="utf-8", low_memory=False)
        except UnicodeDecodeError:
            frame = pd.read_csv(csv_path, encoding="latin1", low_memory=False)
        frame = clean_column_names(frame)
        frames.append(frame)

    df = pd.concat(frames, ignore_index=True, sort=False)
    label_col = find_label_column(df)

    # Normalize labels and drop rows with missing labels
    df = df.dropna(subset=[label_col])
    labels = df[label_col].map(lambda val: normalize_label(val, mode=mode))

    # Drop label + identifier columns
    drop_cols = [label_col] + [c for c in df.columns if c.lower() in DROP_IDENTIFIER_COLUMNS]
    X = df.drop(columns=drop_cols, errors="ignore")

    # Convert every feature column to numeric safely and replace +/-inf with NaN
    for col in X.columns:
        X[col] = pd.to_numeric(X[col], errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan)

    # Add row-wise engineered cybersecurity features
    X = engineer_flow_features(X)

    # Drop exact duplicate (features + label) rows BEFORE splitting to prevent leakage
    combined = X.copy()
    combined["__label__"] = labels.values
    before_dedup = len(combined)
    combined = combined.drop_duplicates()
    removed = before_dedup - len(combined)
    if removed:
        logger.info("Removed %d duplicate rows before train/val/test split.", removed)

    # Optional stratified subsampling for laptop memory/speed
    if max_rows is not None and len(combined) > max_rows:
        # First drop classes with < 2 rows so initial stratified subsample works
        pre_counts = combined["__label__"].value_counts()
        too_tiny = pre_counts[pre_counts < 2].index.tolist()
        if too_tiny:
            combined = combined[~combined["__label__"].isin(too_tiny)]
        logger.info("Stratified subsampling from %d to %d rows.", len(combined), max_rows)
        combined, _ = train_test_split(
            combined,
            train_size=max_rows,
            stratify=combined["__label__"],
            random_state=random_state,
        )

    # Ensure every remaining class has enough rows for a 3-way 70/15/15 stratified split
    class_counts = combined["__label__"].value_counts()
    rare_classes = class_counts[class_counts < 10].index.tolist()
    if rare_classes:
        logger.warning(
            "Dropping ultra-rare classes (<10 samples after subsampling): %s", rare_classes
        )
        combined = combined[~combined["__label__"].isin(rare_classes)]

    y_clean = combined.pop("__label__").reset_index(drop=True)
    X_clean = combined.reset_index(drop=True)
    return X_clean, y_clean


@dataclass
class DatasetSplits:
    """Stratified train / validation / test splits (raw before fitting preprocessor)."""

    X_train: pd.DataFrame
    X_val: pd.DataFrame
    X_test: pd.DataFrame
    y_train: pd.Series
    y_val: pd.Series
    y_test: pd.Series


def split_dataset(
    X: pd.DataFrame,
    y: pd.Series,
    val_size: float = 0.15,
    test_size: float = 0.15,
    random_state: int = 42,
) -> DatasetSplits:
    """Perform stratified 3-way split BEFORE any fitting or scaling."""
    if val_size <= 0 or test_size <= 0 or (val_size + test_size) >= 1.0:
        raise ValueError("val_size and test_size must be positive and sum to < 1.0.")

    holdout_ratio = val_size + test_size
    X_train, X_holdout, y_train, y_holdout = train_test_split(
        X,
        y,
        test_size=holdout_ratio,
        stratify=y,
        random_state=random_state,
    )
    relative_test_ratio = test_size / holdout_ratio
    X_val, X_test, y_val, y_test = train_test_split(
        X_holdout,
        y_holdout,
        test_size=relative_test_ratio,
        stratify=y_holdout,
        random_state=random_state,
    )
    return DatasetSplits(
        X_train=X_train.reset_index(drop=True),
        X_val=X_val.reset_index(drop=True),
        X_test=X_test.reset_index(drop=True),
        y_train=y_train.reset_index(drop=True),
        y_val=y_val.reset_index(drop=True),
        y_test=y_test.reset_index(drop=True),
    )


@dataclass
class CICPreprocessor:
    """Train-only fitted preprocessing bundle + baseline stats for explanations & drift."""

    feature_columns: list[str] = field(default_factory=list)
    imputer: SimpleImputer | None = None
    scaler: StandardScaler | None = None
    label_encoder: LabelEncoder | None = None
    clip_low: dict[str, float] = field(default_factory=dict)
    clip_high: dict[str, float] = field(default_factory=dict)
    reference_stats: dict[str, dict[str, Any]] = field(default_factory=dict)
    benign_stats: dict[str, dict[str, float]] = field(default_factory=dict)

    def fit(self, X_train: pd.DataFrame, y_train: pd.Series) -> CICPreprocessor:
        """Fit imputer, clipper, scaler, label encoder, and drift baseline on TRAIN ONLY."""
        # Keep only numeric columns that are not entirely NaN and have non-zero variance
        valid_cols: list[str] = []
        for col in X_train.columns:
            series = pd.to_numeric(X_train[col], errors="coerce").replace([np.inf, -np.inf], np.nan)
            non_null = series.dropna()
            if len(non_null) == 0:
                continue
            if float(non_null.std(ddof=0)) > 1e-12:
                valid_cols.append(col)

        if not valid_cols:
            raise ValueError("No valid non-constant numeric features found in training data.")

        self.feature_columns = valid_cols
        X_sel = X_train[self.feature_columns].copy()

        # Fit median imputer strictly on training data
        self.imputer = SimpleImputer(strategy="median")
        X_imp = pd.DataFrame(
            self.imputer.fit_transform(X_sel),
            columns=self.feature_columns,
        )

        # Save outlier clipping bounds (0.1% - 99.9%) from training data
        self.clip_low = {}
        self.clip_high = {}
        for col in self.feature_columns:
            low = float(X_imp[col].quantile(0.001))
            high = float(X_imp[col].quantile(0.999))
            self.clip_low[col] = low
            self.clip_high[col] = high
            X_imp[col] = X_imp[col].clip(lower=low, upper=high)

        # Fit StandardScaler strictly on training data
        self.scaler = StandardScaler()
        self.scaler.fit(X_imp.values)

        # Fit LabelEncoder strictly on training labels
        self.label_encoder = LabelEncoder()
        self.label_encoder.fit(y_train.values)

        # Build reference distribution histograms for PSI/KS drift detection
        self.reference_stats = {}
        self.benign_stats = {}
        benign_mask = (y_train.values == "BENIGN")
        for col in self.feature_columns:
            vals = X_imp[col].to_numpy(dtype=np.float64)
            edges = np.unique(np.quantile(vals, np.linspace(0.0, 1.0, 11)))
            if len(edges) >= 3:
                counts, _ = np.histogram(vals, bins=edges)
                props = np.clip(counts / max(counts.sum(), 1), 1e-6, 1.0)
                hist_edges = edges.tolist()
                hist_props = (props / props.sum()).tolist()
            else:
                hist_edges = []
                hist_props = []

            self.reference_stats[col] = {
                "mean": float(vals.mean()),
                "std": float(max(vals.std(ddof=0), 1e-6)),
                "median": float(np.median(vals)),
                "bin_edges": hist_edges,
                "bin_proportions": hist_props,
                # Keep a small bounded sample (<=1000 values) for fast two-sample KS tests
                "sample": np.random.default_rng(42)
                .choice(vals, size=min(len(vals), 1000), replace=False)
                .round(6)
                .tolist(),
            }

            if benign_mask.any():
                b_vals = vals[benign_mask]
                self.benign_stats[col] = {
                    "mean": float(b_vals.mean()),
                    "std": float(max(b_vals.std(ddof=0), 1e-6)),
                }
            else:
                self.benign_stats[col] = {
                    "mean": float(vals.mean()),
                    "std": float(max(vals.std(ddof=0), 1e-6)),
                }

        return self

    def _align_and_impute(self, X: pd.DataFrame) -> pd.DataFrame:
        """Align incoming features to training columns, apply engineering, and impute."""
        assert self.imputer is not None, "Preprocessor must be fitted before transform."
        df = clean_column_names(X)
        # Convert numeric safely first
        for col in df.columns:
            df[col] = pd.to_numeric(df[col], errors="coerce")
        df = engineer_flow_features(df)

        aligned = pd.DataFrame(index=df.index)
        for col in self.feature_columns:
            if col in df.columns:
                aligned[col] = df[col].replace([np.inf, -np.inf], np.nan)
            else:
                aligned[col] = np.nan

        imputed = pd.DataFrame(
            self.imputer.transform(aligned),
            columns=self.feature_columns,
            index=df.index,
        )
        for col in self.feature_columns:
            imputed[col] = imputed[col].clip(lower=self.clip_low[col], upper=self.clip_high[col])
        return imputed

    def transform_unscaled(self, X: pd.DataFrame) -> np.ndarray:
        """Return aligned, imputed, clipped (unscaled) numpy matrix for tree models."""
        return self._align_and_impute(X).to_numpy(dtype=np.float32)

    def transform_scaled(self, X: pd.DataFrame) -> np.ndarray:
        """Return aligned, imputed, clipped, and StandardScaled numpy matrix."""
        assert self.scaler is not None, "Preprocessor must be fitted before transform."
        imp = self._align_and_impute(X)
        return self.scaler.transform(imp.values).astype(np.float32)

    def encode_labels(self, y: pd.Series) -> np.ndarray:
        assert self.label_encoder is not None, "Preprocessor must be fitted before encode_labels."
        return self.label_encoder.transform(y.values)

    def decode_labels(self, y_encoded: np.ndarray) -> list[str]:
        assert self.label_encoder is not None, "Preprocessor must be fitted before decode_labels."
        return [str(label) for label in self.label_encoder.inverse_transform(y_encoded)]

    @property
    def classes(self) -> list[str]:
        assert self.label_encoder is not None
        return [str(c) for c in self.label_encoder.classes_]
