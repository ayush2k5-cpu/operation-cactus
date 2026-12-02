"""Window dataset builder and Logistic Regression trainer for FlowSight (ticket #55).

Builds per-Entity sliding-window feature vectors using the exact ReplaySource and
FlowSight window code used at run time, splits train and test strictly by capture,
trains a Logistic Regression model with a fixed seed, and writes deterministic model
and metrics artifacts.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import logging
import random
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.preprocessing import StandardScaler

from capture.replay import ReplaySource
from eval.labels import find_labels_file, load_labels
from eval.metrics import (
    f1,
    false_alarm_rate,
    false_alarms,
    hits,
    misses,
    precision,
    recall,
    true_negatives,
)
from flowsight.detector import FlowSight, FlowSightConfig
from flowsight.features import FLOWSIGHT_FEATURE_NAMES

DEFAULT_CIC_DIR = Path("data/cic-bell-dns-exf-2021")
DEFAULT_LAB_DIR = Path("data/test")
DEFAULT_MODEL_OUT = Path("flowsight/model.json")
DEFAULT_RESULTS_DIR = Path("eval/results")
VALID_PROVENANCES = ("tool_generated", "generated_benign", "crafted")


class TrainingDataError(RuntimeError):
    """Raised when required labelled multi-capture training data is unavailable."""


@dataclass(frozen=True)
class CaptureSpec:
    """One labelled pcap capture and its dataset provenance."""

    pcap: Path
    provenance: str  # "tool_generated", "generated_benign", or "crafted"
    labels_path: Path | None = None

    @property
    def capture_id(self) -> str:
        return self.pcap.as_posix()


@dataclass(frozen=True)
class WindowSample:
    """One labelled FlowSight window emitted for a FlowRecord."""

    capture_id: str
    provenance: str
    entity: tuple[str, str]
    label: int  # 1 = tunnel, 0 = benign
    features: tuple[float, float, float, float]


def infer_provenance(pcap: Path, dataset_type: str) -> str:
    """Infer capture provenance tag from path/name when not supplied explicitly."""
    if dataset_type == "crafted":
        return "crafted"
    name = pcap.name.lower()
    if any(tok in name for tok in ("tunnel", "attack", "heavy_", "light_")):
        return "tool_generated"
    if "benign" in name:
        return "generated_benign"
    return "tool_generated"


def discover_captures(
    capture_dirs: list[Path],
    dataset_type: str = "real",
) -> list[CaptureSpec]:
    """Find labelled `.pcap` files under *capture_dirs*, sorted deterministically."""
    specs: list[CaptureSpec] = []
    seen: set[Path] = set()
    for base in capture_dirs:
        if not base.is_dir():
            continue
        for pcap in sorted(base.rglob("*.pcap")):
            resolved = pcap.resolve()
            if resolved in seen:
                continue
            try:
                labels_path = find_labels_file(pcap)
            except FileNotFoundError:
                continue
            seen.add(resolved)
            specs.append(
                CaptureSpec(
                    pcap=pcap,
                    provenance=infer_provenance(pcap, dataset_type),
                    labels_path=labels_path,
                )
            )
    return sorted(specs, key=lambda s: s.capture_id)


def build_window_dataset(
    captures: list[CaptureSpec],
    config: FlowSightConfig | None = None,
) -> tuple[list[WindowSample], dict[str, dict]]:
    """Replay *captures* through FlowSight's window code and collect labelled windows."""
    cfg = config or FlowSightConfig()
    samples: list[WindowSample] = []
    capture_meta: dict[str, dict] = {}

    for spec in sorted(captures, key=lambda c: c.capture_id):
        if spec.provenance not in VALID_PROVENANCES:
            raise ValueError(
                f"Invalid provenance '{spec.provenance}' for {spec.pcap}: "
                f"expected one of {VALID_PROVENANCES}"
            )
        labels_path = spec.labels_path or find_labels_file(spec.pcap)
        labels = load_labels(labels_path)

        detector = FlowSight(cfg)
        tunnel_count = 0
        benign_count = 0

        for flow in ReplaySource(spec.pcap).flows():
            feats = detector.window_features(flow)
            if feats is None:
                continue
            entity = (flow.src_ip, flow.dst_ip)
            raw_label = labels.get(entity)
            if raw_label is None:
                continue
            y = 1 if raw_label == "tunnel" else 0
            if y == 1:
                tunnel_count += 1
            else:
                benign_count += 1
            vec = tuple(float(feats[name]) for name in FLOWSIGHT_FEATURE_NAMES)
            samples.append(
                WindowSample(
                    capture_id=spec.capture_id,
                    provenance=spec.provenance,
                    entity=entity,
                    label=y,
                    features=(vec[0], vec[1], vec[2], vec[3]),
                )
            )

        capture_meta[spec.capture_id] = {
            "capture": spec.capture_id,
            "pcap_name": spec.pcap.name,
            "provenance": spec.provenance,
            "tunnel_windows": tunnel_count,
            "benign_windows": benign_count,
            "window_count": tunnel_count + benign_count,
        }

    return samples, capture_meta


def _split_bucket(
    items: list[str], test_ratio: float, rng: random.Random
) -> tuple[list[str], list[str]]:
    shuffled = sorted(items)
    rng.shuffle(shuffled)
    if len(shuffled) < 2:
        return shuffled, []
    n_test = max(1, min(len(shuffled) - 1, round(len(shuffled) * test_ratio)))
    return sorted(shuffled[n_test:]), sorted(shuffled[:n_test])


def split_by_capture(
    capture_meta: dict[str, dict],
    seed: int = 42,
    test_ratio: float = 0.25,
) -> tuple[list[str], list[str]]:
    """Split capture IDs into disjoint train and test sets, stratified by class presence."""
    rng = random.Random(seed)
    tunnel_only: list[str] = []
    benign_only: list[str] = []
    mixed: list[str] = []

    for cid in sorted(capture_meta):
        meta = capture_meta[cid]
        has_t = meta["tunnel_windows"] > 0
        has_b = meta["benign_windows"] > 0
        if has_t and has_b:
            mixed.append(cid)
        elif has_t:
            tunnel_only.append(cid)
        elif has_b:
            benign_only.append(cid)

    tr_t, te_t = _split_bucket(tunnel_only, test_ratio, rng)
    tr_b, te_b = _split_bucket(benign_only, test_ratio, rng)
    tr_m, te_m = _split_bucket(mixed, test_ratio, rng)

    train_ids = sorted(tr_t + tr_b + tr_m)
    test_ids = sorted(te_t + te_b + te_m)

    if set(train_ids) & set(test_ids):
        raise AssertionError("Capture leakage detected between train and test splits.")

    train_has_t = any(capture_meta[c]["tunnel_windows"] > 0 for c in train_ids)
    train_has_b = any(capture_meta[c]["benign_windows"] > 0 for c in train_ids)
    test_has_t = any(capture_meta[c]["tunnel_windows"] > 0 for c in test_ids)
    test_has_b = any(capture_meta[c]["benign_windows"] > 0 for c in test_ids)
    if not (train_has_t and train_has_b and test_has_t and test_has_b):
        raise TrainingDataError(
            "Cannot form a capture-level train/test split with both tunnel and benign "
            "windows in each split (need >= 2 captures per class or >= 2 mixed captures)."
        )
    return train_ids, test_ids


def validate_real_data_available(
    capture_meta: dict[str, dict],
    dataset_type: str,
) -> None:
    """Fail cleanly instead of training if verified real tunnel data is insufficient."""
    if dataset_type != "real":
        return
    non_crafted = ("tool_generated", "generated_benign")
    tunnel_caps = [
        c
        for c, m in capture_meta.items()
        if m["provenance"] in non_crafted and m["tunnel_windows"] > 0
    ]
    benign_caps = [
        c
        for c, m in capture_meta.items()
        if m["provenance"] in non_crafted and m["benign_windows"] > 0
    ]
    if len(tunnel_caps) < 2 or len(benign_caps) < 2:
        raise TrainingDataError(
            "Insufficient verified real/tool-generated captures on disk for a capture-level "
            f"split (found {len(tunnel_caps)} tunnel captures, {len(benign_caps)} benign "
            "captures with >= 20-packet windows; need at least 2 per class). "
            f"Place the verified CIC-Bell-DNS-EXF-2021 pcaps and .labels under "
            f"'{DEFAULT_CIC_DIR}' (see data/README.md) or pass --real-dir. "
            "Refusing to fall back to crafted pcaps."
        )


def train_and_evaluate(
    captures: list[CaptureSpec],
    dataset_type: str = "real",
    seed: int = 42,
    test_ratio: float = 0.25,
    config: FlowSightConfig | None = None,
) -> tuple[dict, dict]:
    """Build windows, split by capture, fit Logistic Regression, and compute metrics."""
    cfg = config or FlowSightConfig()
    samples, capture_meta = build_window_dataset(captures, config=cfg)
    validate_real_data_available(capture_meta, dataset_type)

    train_ids, test_ids = split_by_capture(capture_meta, seed=seed, test_ratio=test_ratio)
    train_set = set(train_ids)
    test_set = set(test_ids)

    X_train = np.array([s.features for s in samples if s.capture_id in train_set], dtype=float)
    y_train = np.array([s.label for s in samples if s.capture_id in train_set], dtype=int)
    X_test = np.array([s.features for s in samples if s.capture_id in test_set], dtype=float)
    y_test = np.array([s.label for s in samples if s.capture_id in test_set], dtype=int)

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    clf = LogisticRegression(C=1.0, max_iter=1000, random_state=seed)
    clf.fit(X_train_scaled, y_train)

    y_prob = [float(p) for p in clf.predict_proba(X_test_scaled)[:, 1]]
    y_pred = [1 if p >= cfg.score_cut else 0 for p in y_prob]
    y_true = [int(v) for v in y_test]

    prec = precision(y_true, y_pred)
    rec = recall(y_true, y_pred)
    f1_res = f1(y_true, y_pred)
    far = false_alarm_rate(y_true, y_pred)
    roc_auc = float(roc_auc_score(y_test, y_prob)) if len(np.unique(y_test)) > 1 else None

    model_payload = {
        "model_type": "logistic_regression",
        "feature_names": list(FLOWSIGHT_FEATURE_NAMES),
        "scaler_mean": [float(v) for v in scaler.mean_],
        "scaler_scale": [float(v) for v in scaler.scale_],
        "coef": [float(v) for v in clf.coef_[0]],
        "intercept": float(clf.intercept_[0]),
        "window_seconds": cfg.window_seconds,
        "burst_limit_ms": cfg.burst_limit_ms,
        "min_packets": cfg.min_packets,
        "score_cut": cfg.score_cut,
        "seed": seed,
        "dataset_type": dataset_type,
        "train_captures": train_ids,
        "test_captures": test_ids,
    }

    capture_records = []
    for cid in sorted(capture_meta):
        rec_meta = dict(capture_meta[cid])
        rec_meta["split"] = "train" if cid in train_set else "test"
        capture_records.append(rec_meta)

    metrics_payload = {
        "dataset_type": dataset_type,
        "data_label": "synthetic" if dataset_type == "crafted" else "real",
        "seed": seed,
        "threshold_used": cfg.score_cut,
        "feature_names": list(FLOWSIGHT_FEATURE_NAMES),
        "train_windows": int(len(y_train)),
        "test_windows": int(len(y_test)),
        "train_counts": {
            "tunnel": int(np.sum(y_train == 1)),
            "benign": int(np.sum(y_train == 0)),
        },
        "test_counts": {
            "tunnel": int(np.sum(y_test == 1)),
            "benign": int(np.sum(y_test == 0)),
        },
        "metrics": {
            "tp": hits(y_true, y_pred),
            "fp": false_alarms(y_true, y_pred),
            "fn": misses(y_true, y_pred),
            "tn": true_negatives(y_true, y_pred),
            "precision": prec.ratio,
            "precision_raw": f"{prec.numerator}/{prec.denominator}",
            "recall": rec.ratio,
            "recall_raw": f"{rec.numerator}/{rec.denominator}",
            "f1": f1_res.ratio,
            "f1_raw": f"{f1_res.numerator}/{f1_res.denominator}",
            "false_alarm_rate": far.ratio,
            "false_alarm_rate_raw": f"{far.numerator}/{far.denominator}",
            "roc_auc": roc_auc,
        },
        "train_captures": train_ids,
        "test_captures": test_ids,
        "captures": capture_records,
    }
    return model_payload, metrics_payload


def write_artifacts(
    model_payload: dict,
    metrics_payload: dict,
    model_out: Path,
    results_dir: Path,
) -> tuple[Path, Path, Path]:
    """Write deterministic model JSON, metrics JSON, and metrics CSV."""
    model_out.parent.mkdir(parents=True, exist_ok=True)
    results_dir.mkdir(parents=True, exist_ok=True)

    prefix = (
        "flowsight_crafted_metrics"
        if metrics_payload["dataset_type"] == "crafted"
        else "flowsight_real_metrics"
    )
    metrics_json = results_dir / f"{prefix}.json"
    metrics_csv = results_dir / f"{prefix}.csv"

    model_out.write_text(json.dumps(model_payload, indent=2) + "\n", encoding="utf-8")
    metrics_json.write_text(json.dumps(metrics_payload, indent=2) + "\n", encoding="utf-8")

    m = metrics_payload["metrics"]
    provenances = defaultdict(int)
    for rec in metrics_payload["captures"]:
        provenances[rec["provenance"]] += 1

    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "dataset_type",
            "data_label",
            "seed",
            "tool_generated_captures",
            "generated_benign_captures",
            "crafted_captures",
            "train_windows",
            "test_windows",
            "tp",
            "fp",
            "fn",
            "tn",
            "precision",
            "precision_raw",
            "recall",
            "recall_raw",
            "f1",
            "f1_raw",
            "roc_auc",
        ]
    )
    writer.writerow(
        [
            metrics_payload["dataset_type"],
            metrics_payload["data_label"],
            metrics_payload["seed"],
            provenances["tool_generated"],
            provenances["generated_benign"],
            provenances["crafted"],
            metrics_payload["train_windows"],
            metrics_payload["test_windows"],
            m["tp"],
            m["fp"],
            m["fn"],
            m["tn"],
            f"{m['precision']:.4f}" if m["precision"] is not None else "",
            m["precision_raw"],
            f"{m['recall']:.4f}" if m["recall"] is not None else "",
            m["recall_raw"],
            f"{m['f1']:.4f}" if m["f1"] is not None else "",
            m["f1_raw"],
            f"{m['roc_auc']:.4f}" if m["roc_auc"] is not None else "",
        ]
    )
    metrics_csv.write_text(buf.getvalue(), encoding="utf-8")
    return model_out, metrics_json, metrics_csv


def main(argv: list[str] | None = None) -> int:
    logging.getLogger("capture.replay").setLevel(logging.ERROR)
    parser = argparse.ArgumentParser(
        prog="eval.train_flowsight",
        description="Build FlowSight training windows by capture and train Logistic Regression.",
    )
    parser.add_argument(
        "--real-dir",
        type=Path,
        action="append",
        default=None,
        help="directory of labelled real/tool-generated pcaps (repeatable)",
    )
    parser.add_argument(
        "--crafted-dir",
        type=Path,
        action="append",
        default=None,
        help="explicit directory of crafted pcaps (writes crafted metrics separately)",
    )
    parser.add_argument("--seed", type=int, default=42, help="fixed seed for split and training")
    parser.add_argument("--test-ratio", type=float, default=0.25, help="held-out capture ratio")
    parser.add_argument(
        "--model-out",
        type=Path,
        default=DEFAULT_MODEL_OUT,
        help="output path for the trained model JSON",
    )
    parser.add_argument(
        "--results-dir",
        type=Path,
        default=DEFAULT_RESULTS_DIR,
        help="directory for metrics JSON and CSV outputs",
    )
    args = parser.parse_args(argv)

    if args.crafted_dir:
        dataset_type = "crafted"
        dirs = args.crafted_dir
    else:
        dataset_type = "real"
        dirs = args.real_dir or [DEFAULT_CIC_DIR, DEFAULT_LAB_DIR]

    captures = discover_captures(dirs, dataset_type=dataset_type)
    if not captures:
        searched = ", ".join(str(d) for d in dirs)
        print(
            f"error: no labelled captures found in [{searched}]. "
            f"Cannot train FlowSight without verified labelled captures.",
            file=sys.stderr,
        )
        return 2

    try:
        model_payload, metrics_payload = train_and_evaluate(
            captures=captures,
            dataset_type=dataset_type,
            seed=args.seed,
            test_ratio=args.test_ratio,
        )
    except TrainingDataError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    model_path, json_path, csv_path = write_artifacts(
        model_payload,
        metrics_payload,
        model_out=args.model_out,
        results_dir=args.results_dir,
    )
    m = metrics_payload["metrics"]
    print(
        f"FlowSight trained ({metrics_payload['dataset_type']}, seed={args.seed}): "
        f"train_windows={metrics_payload['train_windows']} "
        f"test_windows={metrics_payload['test_windows']}"
    )
    print(
        f"Metrics: precision={m['precision_raw']} recall={m['recall_raw']} "
        f"f1={m['f1_raw']} roc_auc={m['roc_auc']}"
    )
    print(f"Model written to: {model_path}")
    print(f"Metrics written to: {json_path} and {csv_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
