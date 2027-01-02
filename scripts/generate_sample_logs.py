"""Generate a small SYNTHETIC network-flow CSV strictly for smoke testing and UI uploads.

IMPORTANT: This synthetic file is NOT CIC-IDS2017 and must NEVER be reported as
final academic benchmark metrics. Replace with the official CIC-IDS2017 CSVs in
`data/raw/cicids2017/` for real model evaluation.

Usage (from autonomous-soc-agent/):
    python scripts/generate_sample_logs.py
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd


def build_synthetic_flows(n_per_class: int = 150, seed: int = 42) -> pd.DataFrame:
    """Create clearly separable synthetic CIC-IDS2017-formatted flow records."""
    rng = np.random.default_rng(seed)
    rows: list[dict] = []

    class_profiles = {
        "BENIGN": dict(
            port=443, dur=(50000, 15000), fwd_p=(8, 3), bwd_p=(7, 3), fwd_len=(900, 250),
            bwd_len=(1400, 400), syn=0.05, ack=0.9, rst=0.02, psh=0.4, iat=(8000, 2500),
        ),
        "DDoS": dict(
            port=80, dur=(8000, 2000), fwd_p=(180, 40), bwd_p=(2, 1), fwd_len=(22000, 5000),
            bwd_len=(120, 40), syn=0.95, ack=0.1, rst=0.15, psh=0.1, iat=(45, 15),
        ),
        "PortScan": dict(
            port=22, dur=(150, 50), fwd_p=(2, 0.5), bwd_p=(1, 0.5), fwd_len=(80, 20),
            bwd_len=(40, 15), syn=0.9, ack=0.05, rst=0.85, psh=0.0, iat=(75, 25),
        ),
        "BruteForce": dict(
            port=22, dur=(120000, 25000), fwd_p=(35, 8), bwd_p=(32, 8), fwd_len=(3200, 700),
            bwd_len=(2600, 600), syn=0.3, ack=0.95, rst=0.4, psh=0.85, iat=(3500, 900),
        ),
    }

    for label, p in class_profiles.items():
        for _ in range(n_per_class):
            dur = max(float(rng.normal(*p["dur"])), 10.0)
            fwd_p = max(int(round(rng.normal(*p["fwd_p"]))), 1)
            bwd_p = max(int(round(rng.normal(*p["bwd_p"]))), 0)
            fwd_len = max(float(rng.normal(*p["fwd_len"])), 0.0)
            bwd_len = max(float(rng.normal(*p["bwd_len"])), 0.0)
            dur_s = dur / 1_000_000.0
            total_bytes = fwd_len + bwd_len
            total_pkts = max(fwd_p + bwd_p, 1)

            rows.append(
                {
                    " Destination Port": int(p["port"] if label != "PortScan" else rng.integers(20, 10000)),
                    " Flow Duration": round(dur, 2),
                    " Total Fwd Packets": fwd_p,
                    " Total Backward Packets": bwd_p,
                    "Total Length of Fwd Packets": round(fwd_len, 2),
                    " Total Length of Bwd Packets": round(bwd_len, 2),
                    " Fwd Packet Length Max": round(fwd_len / max(fwd_p, 1) * 1.4, 2),
                    " Fwd Packet Length Min": round(max(fwd_len / max(fwd_p, 1) * 0.4, 0.0), 2),
                    " Fwd Packet Length Mean": round(fwd_len / max(fwd_p, 1), 2),
                    "Bwd Packet Length Max": round(bwd_len / max(bwd_p, 1) * 1.3, 2),
                    " Bwd Packet Length Mean": round(bwd_len / max(bwd_p, 1), 2),
                    "Flow Bytes/s": round(total_bytes / max(dur_s, 1e-4), 2),
                    " Flow Packets/s": round(total_pkts / max(dur_s, 1e-4), 2),
                    " Flow IAT Mean": round(max(float(rng.normal(*p["iat"])), 1.0), 2),
                    " Flow IAT Std": round(max(float(rng.normal(p["iat"][1], p["iat"][1] * 0.2)), 1.0), 2),
                    "Fwd PSH Flags": int(rng.random() < p["psh"]),
                    "FIN Flag Count": int(rng.random() < 0.1),
                    " SYN Flag Count": int(rng.random() < p["syn"]),
                    " RST Flag Count": int(rng.random() < p["rst"]),
                    " PSH Flag Count": int(rng.random() < p["psh"]),
                    " ACK Flag Count": int(rng.random() < p["ack"]),
                    " URG Flag Count": 0,
                    " Average Packet Size": round(total_bytes / total_pkts, 2),
                    "Init_Win_bytes_forward": int(rng.integers(512, 65535)),
                    " Init_Win_bytes_backward": int(rng.integers(0, 65535)),
                    "Active Mean": round(dur * 0.3, 2),
                    "Idle Mean": round(dur * 0.1, 2),
                    " Label": label,
                }
            )

    df = pd.DataFrame(rows).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    return df


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    out_dir = root / "data" / "sample_logs"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "synthetic_cicids_smoke_test.csv"
    df = build_synthetic_flows(n_per_class=200, seed=42)
    df.to_csv(out_path, index=False)
    print(f"[OK] Generated {len(df)} SYNTHETIC smoke-test rows -> {out_path}")
    print("[NOTE] Use real CIC-IDS2017 CSVs in data/raw/cicids2017/ for final metrics.")


if __name__ == "__main__":
    main()
