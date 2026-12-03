"""Retrain the Paper 1 fused 8-feature baseline on GKMKB captures (#87).

Computes Paper 1's eight features (four FlowSight metadata features + four CoverTrace
protocol indicators) per pooled (capture, Entity), fits StandardScaler +
LogisticRegression with a fixed seed on a strictly capture-disjoint training split,
writes crafted and real-traffic results to separate files with raw counts, and saves
Paper 1's own synthetic numbers (96.0% accuracy, 0.970 AUC) in one isolated sentence
outside every table row.
"""

from __future__ import annotations

import argparse
import csv
import io
import sys
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from capture.replay import ReplaySource
from contracts.models import DnsQuery, FlowRecord
from covertrace.entropy import shannon_entropy
from eval.gate_comparison import (
    _fmt_ratio,
    discover_real_pcaps,
    discover_unique_crafted_pcaps,
    split_crafted_tuning_heldout,
)
from eval.labels import find_labels_file, load_labels
from eval.metrics import (
    MetricRatio,
    auc,
    f1,
    false_alarm_rate,
    false_alarms,
    hits,
    misses,
    precision,
    recall,
    true_negatives,
)
from eval.runner import split_captures
from flowsight.features import (
    flow_avg_pkt_size_log,
    flow_burst_ratio,
    flow_iat_mean_ms,
    flow_pkt_size_variance,
)
from flowsight.settings import FLOWSIGHT_BURST_LIMIT_MS

EVAL_THRESHOLDS: tuple[float, ...] = (0.50, 0.70)

FEATURE_NAMES: tuple[str, ...] = (
    "flow_avg_pkt_size_log",
    "flow_pkt_size_variance",
    "flow_iat_mean_ms",
    "flow_burst_ratio",
    "dns_subdomain_entropy",
    "icmp_timing_chi2",
    "http_header_anomaly_score",
    "protocol_struct_deviation",
)

PAPER1_SYNTHETIC_SENTENCE: str = (
    "Synthetic, from the paper: Paper 1's fused 8-feature logistic regression benchmark "
    "reported 96.0% accuracy and 0.970 AUC on 1,000 synthetic records; those synthetic "
    "figures are prior baseline context only and are never combined with engine or lab "
    "capture tables."
)

REAL_LIMITATION_NOTE: str = (
    "data/test holds only 1 benign (benign_dns_generated.pcap) and 1 tunnel "
    "(tunnel_dns_tool.pcap) capture with CIC-Bell-DNS-EXF-2021 excluded (ReplaySource "
    "yields empty dns_queries); real train/test within data/test is single-class per fold, "
    "so the model is trained capture-disjointly on crafted tuning pcaps and tested on all "
    "real captures. HTTP header anomaly stays 0.0 on DNS-only pcaps."
)


@dataclass(frozen=True)
class EntitySample:
    """Pooled 8-feature sample and label for one (capture, Entity)."""

    pcap: Path
    entity: tuple[str, str]
    label: int
    features: tuple[float, ...]


@dataclass(frozen=True)
class BaselineEvalRow:
    """Aggregated classification metrics for one threshold and split."""

    dataset_type: str
    threshold: float
    hits: int
    misses: int
    false_alarms: int
    true_negatives: int
    precision: MetricRatio
    recall: MetricRatio
    f1: MetricRatio
    false_alarm_rate: MetricRatio
    roc_auc: float | None


@dataclass(frozen=True)
class EntityPredictionRow:
    """Per-entity predicted probability from the retrained Paper 1 baseline."""

    pcap_name: str
    entity: tuple[str, str]
    true_label: str
    prob_tunnel: float


def _icmp_chi_square(icmp_times: list[datetime], num_bins: int = 10) -> float:
    """Compute ICMP timing gap chi-square uniformity statistic matching CoverTrace."""
    if len(icmp_times) < 20:
        return 0.0
    times = sorted(icmp_times)
    deduped = [times[0]]
    for t in times[1:]:
        if (t - deduped[-1]).total_seconds() > 0.01:
            deduped.append(t)
    if len(deduped) < 20:
        return 0.0
    gaps = sorted((right - left).total_seconds() for left, right in zip(deduped, deduped[1:]))
    trim = len(gaps) // 10
    gaps = gaps[trim : len(gaps) - trim]
    if len(gaps) < 2:
        return 0.0
    gap_mean = sum(gaps) / len(gaps)
    if gap_mean <= 0:
        return 0.0
    gap_std = (sum((g - gap_mean) ** 2 for g in gaps) / len(gaps)) ** 0.5
    cv = gap_std / gap_mean
    if cv < 0.0005:
        return float(len(gaps) * (num_bins - 1))
    if cv < 0.1:
        return 0.0
    lo, hi = min(gaps), max(gaps)
    if hi - lo < 1e-9:
        return float(len(gaps) * (num_bins - 1))
    bin_width = (hi - lo) / num_bins
    observed = [0] * num_bins
    for g in gaps:
        idx = min(int((g - lo) / bin_width), num_bins - 1)
        observed[idx] += 1
    expected = len(gaps) / num_bins
    return sum((o - expected) ** 2 / expected for o in observed)


def _dns_structural_deviation(dns_queries: list[DnsQuery]) -> float:
    """Compute CoverTrace DNS structural deviation indicator across pooled queries."""
    if not dns_queries:
        return 0.0
    n = len(dns_queries)
    long_frac = sum(1 for q in dns_queries if len(q.qname.strip(".")) >= 50) / n
    txt_null_frac = sum(1 for q in dns_queries if q.qtype.upper() in ("TXT", "NULL")) / n
    times = sorted(q.ts for q in dns_queries)
    burst = 0.0
    if n >= 20:
        burst_win = timedelta(seconds=10.0)
        for i in range(n - 20 + 1):
            if times[i + 19] - times[i] <= burst_win:
                burst = 0.1
                break
    return min(1.0, max(long_frac, 1.0 if txt_null_frac > 0.5 else 0.0) + burst)


def extract_entity_samples(pcaps: list[Path]) -> list[EntitySample]:
    """Build pooled Paper 1 8-feature vectors per (capture, Entity)."""
    samples: list[EntitySample] = []
    for pcap in sorted(pcaps, key=lambda p: p.as_posix()):
        labels = load_labels(find_labels_file(pcap))
        by_entity: dict[tuple[str, str], list[FlowRecord]] = defaultdict(list)
        for flow in ReplaySource(pcap).flows():
            by_entity[(flow.src_ip, flow.dst_ip)].append(flow)

        for entity, label_str in sorted(labels.items()):
            flows = by_entity.get(entity, [])
            pkt_events: list[tuple[datetime, int]] = []
            dns_queries: list[DnsQuery] = []
            icmp_times: list[datetime] = []
            http_headers: list[str] = []

            for flow in flows:
                if flow.pkt_sizes:
                    t = flow.start_ts
                    for i, size in enumerate(flow.pkt_sizes):
                        if i > 0 and i - 1 < len(flow.iat_ms):
                            t = t + timedelta(milliseconds=flow.iat_ms[i - 1])
                        pkt_events.append((t, size))
                else:
                    pkt_events.append((flow.start_ts, flow.byte_count))
                dns_queries.extend(flow.dns_queries)
                icmp_times.extend(flow.icmp_ts)
                http_headers.extend(flow.http_header_names)

            pkt_events.sort(key=lambda pair: pair[0])
            sizes = [size for _, size in pkt_events]
            iat_ms = [
                (b[0] - a[0]).total_seconds() * 1000.0
                for a, b in zip(pkt_events, pkt_events[1:], strict=False)
            ]
            sub_labels = [q.qname.split(".")[0] for q in dns_queries if q.qname.split(".")[0]]
            mean_entropy = (
                sum(shannon_entropy(lbl) for lbl in sub_labels) / len(sub_labels)
                if sub_labels
                else 0.0
            )
            http_anomaly = (
                float(len(set(http_headers))) / max(len(flows), 1) if http_headers else 0.0
            )
            feat_vec = (
                flow_avg_pkt_size_log(sizes),
                flow_pkt_size_variance(sizes),
                flow_iat_mean_ms(iat_ms),
                flow_burst_ratio(iat_ms, FLOWSIGHT_BURST_LIMIT_MS),
                mean_entropy,
                _icmp_chi_square(icmp_times),
                http_anomaly,
                _dns_structural_deviation(dns_queries),
            )
            samples.append(
                EntitySample(
                    pcap=pcap,
                    entity=entity,
                    label=1 if label_str == "tunnel" else 0,
                    features=feat_vec,
                )
            )
    return samples


def train_logistic_baseline(train_samples: list[EntitySample], seed: int = 42) -> Pipeline:
    """Train StandardScaler + LogisticRegression reproducibly on the 8 Paper 1 features."""
    x_train = np.array([s.features for s in train_samples], dtype=float)
    y_train = np.array([s.label for s in train_samples], dtype=int)
    if len(set(y_train.tolist())) < 2:
        raise ValueError("Training split must include both benign and tunnel captures.")
    model = Pipeline(
        [
            ("scaler", StandardScaler()),
            ("lr", LogisticRegression(random_state=seed, max_iter=1000)),
        ]
    )
    model.fit(x_train, y_train)
    return model


def split_real_captures_by_class(
    real_pcaps: list[Path],
    seed: int = 42,
) -> tuple[list[Path], list[Path]] | None:
    """Split real captures by capture per class when >=2 benign and >=2 tunnel exist."""
    benign_caps: list[Path] = []
    tunnel_caps: list[Path] = []
    for pcap in sorted(real_pcaps, key=lambda p: p.as_posix()):
        labels = load_labels(find_labels_file(pcap))
        if any(lbl == "tunnel" for lbl in labels.values()):
            tunnel_caps.append(pcap)
        else:
            benign_caps.append(pcap)
    if len(benign_caps) < 2 or len(tunnel_caps) < 2:
        return None
    b_train, b_test = split_captures(benign_caps, seed=seed, tune_ratio=0.5)
    t_train, t_test = split_captures(tunnel_caps, seed=seed, tune_ratio=0.5)
    train_set = sorted(b_train + t_train, key=lambda p: p.as_posix())
    test_set = sorted(b_test + t_test, key=lambda p: p.as_posix())
    if set(train_set) & set(test_set):
        raise AssertionError("Capture overlap detected in real train/test split.")
    return train_set, test_set


def evaluate_baseline(
    model: Pipeline,
    eval_samples: list[EntitySample],
    dataset_type: str,
) -> tuple[list[BaselineEvalRow], list[EntityPredictionRow]]:
    """Score held-out entity samples across thresholds and compute raw-count metrics."""
    x_eval = np.array([s.features for s in eval_samples], dtype=float)
    probs = model.predict_proba(x_eval)[:, 1].tolist()
    y_true = [s.label for s in eval_samples]
    roc = auc(y_true, probs)

    rows: list[BaselineEvalRow] = []
    for thr in EVAL_THRESHOLDS:
        y_pred = [1 if p >= thr else 0 for p in probs]
        rows.append(
            BaselineEvalRow(
                dataset_type=dataset_type,
                threshold=thr,
                hits=hits(y_true, y_pred),
                misses=misses(y_true, y_pred),
                false_alarms=false_alarms(y_true, y_pred),
                true_negatives=true_negatives(y_true, y_pred),
                precision=precision(y_true, y_pred),
                recall=recall(y_true, y_pred),
                f1=f1(y_true, y_pred),
                false_alarm_rate=false_alarm_rate(y_true, y_pred),
                roc_auc=roc,
            )
        )

    preds = [
        EntityPredictionRow(
            pcap_name=s.pcap.as_posix(),
            entity=s.entity,
            true_label="tunnel" if s.label == 1 else "benign",
            prob_tunnel=round(p, 4),
        )
        for s, p in zip(eval_samples, probs, strict=True)
    ]
    return rows, preds


def write_baseline_csv(
    path: Path,
    seed: int,
    train_captures: list[Path],
    eval_captures: list[Path],
    rows: list[BaselineEvalRow],
    note: str,
) -> None:
    """Write capture-disjoint evaluation CSV for crafted or real data."""
    if set(train_captures) & set(eval_captures):
        raise AssertionError("Train and test capture sets overlap.")
    path.parent.mkdir(parents=True, exist_ok=True)
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "dataset_type",
            "data_label",
            "seed",
            "model",
            "threshold",
            "hits",
            "misses",
            "false_alarms",
            "true_negatives",
            "precision",
            "precision_raw",
            "recall",
            "recall_raw",
            "f1",
            "f1_raw",
            "false_alarm_rate",
            "false_alarm_rate_raw",
            "roc_auc",
            "train_captures",
            "evaluated_captures",
            "train_test_overlap",
            "note",
        ]
    )
    train_str = ";".join(p.as_posix() for p in train_captures)
    eval_str = ";".join(p.as_posix() for p in eval_captures)
    data_label = "real" if rows and rows[0].dataset_type == "real" else "synthetic"
    for r in rows:
        writer.writerow(
            [
                r.dataset_type,
                data_label,
                seed,
                "paper1_logreg_8feat",
                f"{r.threshold:.2f}",
                r.hits,
                r.misses,
                r.false_alarms,
                r.true_negatives,
                f"{r.precision.ratio:.4f}" if r.precision.ratio is not None else "",
                f"{r.precision.numerator}/{r.precision.denominator}",
                f"{r.recall.ratio:.4f}" if r.recall.ratio is not None else "",
                f"{r.recall.numerator}/{r.recall.denominator}",
                f"{r.f1.ratio:.4f}" if r.f1.ratio is not None else "",
                f"{r.f1.numerator}/{r.f1.denominator}",
                f"{r.false_alarm_rate.ratio:.4f}" if r.false_alarm_rate.ratio is not None else "",
                f"{r.false_alarm_rate.numerator}/{r.false_alarm_rate.denominator}",
                f"{r.roc_auc:.4f}" if r.roc_auc is not None else "",
                train_str,
                eval_str,
                "no",
                note,
            ]
        )
    path.write_bytes(buf.getvalue().encode("utf-8"))


def _append_summary_section(
    lines: list[str],
    heading: str,
    train_captures: list[Path],
    eval_captures: list[Path],
    rows: list[BaselineEvalRow],
    preds: list[EntityPredictionRow],
    note: str,
) -> None:
    lines.extend(
        [
            f"## {heading}",
            "",
            f"- Train captures (capture-disjoint): {', '.join(p.as_posix() for p in train_captures)}",
            f"- Test captures (capture-disjoint): {', '.join(p.as_posix() for p in eval_captures)}",
            f"- Note: {note}",
            "",
            "| Threshold | Hits | Misses | FA | TN | Precision | Recall | F1 | FAR | ROC AUC |",
            "|---:|---:|---:|---:|---:|---|---|---|---|---:|",
        ]
    )
    for r in rows:
        auc_str = f"{r.roc_auc:.4f}" if r.roc_auc is not None else "n/a"
        lines.append(
            f"| {r.threshold:.2f} | {r.hits} | {r.misses} | {r.false_alarms} | {r.true_negatives} | "
            f"{_fmt_ratio(r.precision)} | {_fmt_ratio(r.recall)} | {_fmt_ratio(r.f1)} | "
            f"{_fmt_ratio(r.false_alarm_rate)} | {auc_str} |"
        )
    lines.extend(
        [
            "",
            "| Capture | Entity | True Label | Predicted P(tunnel) |",
            "|---|---|---|---:|",
        ]
    )
    for p in preds:
        lines.append(
            f"| {p.pcap_name} | {p.entity[0]}->{p.entity[1]} | {p.true_label} | {p.prob_tunnel:.4f} |"
        )
    lines.append("")


def run_paper1_baseline(
    crafted_dirs: list[Path] | None = None,
    real_dirs: list[Path] | None = None,
    output_dir: Path = Path("eval/results"),
    seed: int = 42,
) -> dict:
    """Retrain Paper 1 logistic regression baseline and emit separate crafted/real files."""
    output_dir.mkdir(parents=True, exist_ok=True)
    crafted_pcaps = discover_unique_crafted_pcaps(crafted_dirs)
    if len(crafted_pcaps) < 2:
        raise ValueError("Need at least 2 unique labelled crafted pcaps for train/test split.")

    tune_pcaps, heldout_pcaps = split_crafted_tuning_heldout(crafted_pcaps, seed=seed)
    tune_samples = extract_entity_samples(tune_pcaps)
    heldout_samples = extract_entity_samples(heldout_pcaps)

    crafted_model = train_logistic_baseline(tune_samples, seed=seed)
    crafted_rows, crafted_preds = evaluate_baseline(crafted_model, heldout_samples, "crafted")
    crafted_note = (
        "Trained on engine crafted tuning split; tested on capture-disjoint crafted held-out split."
    )
    crafted_csv = output_dir / "paper1_baseline_crafted.csv"
    write_baseline_csv(crafted_csv, seed, tune_pcaps, heldout_pcaps, crafted_rows, crafted_note)

    real_pcaps = discover_real_pcaps(real_dirs)
    real_rows: list[BaselineEvalRow] = []
    real_preds: list[EntityPredictionRow] = []
    real_train_pcaps: list[Path] = []
    real_test_pcaps: list[Path] = []
    real_note = REAL_LIMITATION_NOTE

    if real_pcaps:
        real_split = split_real_captures_by_class(real_pcaps, seed=seed)
        if real_split is not None:
            real_train_pcaps, real_test_pcaps = real_split
            real_model = train_logistic_baseline(
                extract_entity_samples(real_train_pcaps), seed=seed
            )
            real_note = "Stratified capture-disjoint real train/test split."
        else:
            real_train_pcaps = tune_pcaps
            real_test_pcaps = real_pcaps
            real_model = crafted_model
        real_rows, real_preds = evaluate_baseline(
            real_model, extract_entity_samples(real_test_pcaps), "real"
        )
        real_csv = output_dir / "paper1_baseline_real.csv"
        write_baseline_csv(real_csv, seed, real_train_pcaps, real_test_pcaps, real_rows, real_note)

    citation_path = output_dir / "paper1_synthetic_sentence.txt"
    citation_path.write_bytes((PAPER1_SYNTHETIC_SENTENCE + "\n").encode("utf-8"))

    summary_path = output_dir / "paper1_baseline_summary.md"
    lines = [
        "# Paper 1 Fused 8-Feature Logistic Regression Baseline (#87)",
        "",
        f"- Seed: `{seed}`",
        f"- Features (`8`): `{', '.join(FEATURE_NAMES)}`",
        f"- Prior Paper 1 citation (outside all metric tables): {PAPER1_SYNTHETIC_SENTENCE}",
        "",
    ]
    _append_summary_section(
        lines,
        "1. Crafted Captures (Engine Capture Split)",
        tune_pcaps,
        heldout_pcaps,
        crafted_rows,
        crafted_preds,
        crafted_note,
    )
    if real_rows:
        _append_summary_section(
            lines,
            "2. Real Captures (Separate Output File)",
            real_train_pcaps,
            real_test_pcaps,
            real_rows,
            real_preds,
            real_note,
        )
    summary_path.write_bytes("\n".join(lines).encode("utf-8"))

    return {
        "seed": seed,
        "train_captures": tune_pcaps,
        "heldout_captures": heldout_pcaps,
        "real_train_captures": real_train_pcaps,
        "real_test_captures": real_test_pcaps,
        "crafted_rows": crafted_rows,
        "crafted_preds": crafted_preds,
        "real_rows": real_rows,
        "real_preds": real_preds,
        "citation_path": citation_path,
        "summary_path": summary_path,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="eval.paper1_baseline",
        description="Retrain Paper 1 8-feature logistic regression baseline on GKMKB captures (#87).",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--output-dir", type=Path, default=Path("eval/results"))
    parser.add_argument("--crafted-dir", type=Path, action="append", default=None)
    parser.add_argument("--real-dir", type=Path, action="append", default=None)
    args = parser.parse_args(argv)

    res = run_paper1_baseline(
        crafted_dirs=args.crafted_dir,
        real_dirs=args.real_dir,
        output_dir=args.output_dir,
        seed=args.seed,
    )
    print(f"Paper 1 baseline evaluation complete (seed={res['seed']}).")
    print(f"Summary: {res['summary_path'].as_posix()}")
    print(PAPER1_SYNTHETIC_SENTENCE)
    return 0


if __name__ == "__main__":
    sys.exit(main())
