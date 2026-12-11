"""Compare CoverTrace alone, FlowSight alone, and the Gate (ticket #88).

Tunes the Gate threshold strictly on a capture-disjoint tuning set, evaluates
CoverTrace alone, FlowSight alone, and the Gate on held-out crafted (including the
hard benign set) and real tool-generated captures, compares false alarms at equal
hits, and renders per-target ROC plots as standalone SVGs.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import random
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from backend.gkmkb.gate import Gate
from backend.gkmkb.pipeline import default_detectors
from backend.gkmkb.settings import load_settings
from capture.replay import ReplaySource
from contracts.models import Detection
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
    roc_points,
    true_negatives,
)
from eval.runner import TARGET_COVERTRACE, TARGET_FLOWSIGHT, TARGET_GATE

THRESHOLDS: tuple[float, ...] = tuple(round(0.50 + 0.05 * i, 2) for i in range(11))
TARGETS: tuple[str, ...] = (TARGET_COVERTRACE, TARGET_FLOWSIGHT, TARGET_GATE)
CRAFTED_CAVEAT = "the crafted control favours the gate by design."


@dataclass(frozen=True)
class CaptureReplay:
    """Replayed detections and ground-truth labels for one pcap capture."""

    pcap: Path
    labels: dict[tuple[str, str], str]
    detections: tuple[Detection, ...]


@dataclass(frozen=True)
class SweepRow:
    """Evaluation metrics for one target at one candidate threshold."""

    target: str
    threshold: float
    hits: int
    misses: int
    false_alarms: int
    true_negatives: int
    precision: MetricRatio
    recall: MetricRatio
    f1: MetricRatio
    false_alarm_rate: MetricRatio


@dataclass(frozen=True)
class EqualHitRow:
    """Lowest false alarms achieved by each target for a given hit count."""

    hits: int
    target: str
    threshold: float | None
    false_alarms: int | None
    true_negatives: int | None
    far: MetricRatio | None


def _sha256_bytes(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def discover_unique_crafted_pcaps(dirs: list[Path] | None = None) -> list[Path]:
    """Find labelled crafted pcaps and deduplicate byte-identical files across dirs."""
    search_dirs = dirs or [Path("data/eval"), Path("data/demo")]
    candidates: list[Path] = []
    for base in search_dirs:
        if not base.is_dir():
            continue
        for pcap in sorted(base.glob("*.pcap")):
            try:
                find_labels_file(pcap)
                candidates.append(pcap)
            except FileNotFoundError:
                continue

    by_hash: dict[str, Path] = {}
    for pcap in sorted(candidates, key=lambda p: p.as_posix()):
        digest = _sha256_bytes(pcap)
        if digest not in by_hash:
            by_hash[digest] = pcap
    return sorted(by_hash.values(), key=lambda p: p.as_posix())


def discover_real_pcaps(dirs: list[Path] | None = None) -> list[Path]:
    """Find labelled real/lab-generated pcaps (defaults to data/test)."""
    search_dirs = dirs or [Path("data/test")]
    found: list[Path] = []
    for base in search_dirs:
        if not base.is_dir():
            continue
        for pcap in sorted(base.glob("*.pcap")):
            try:
                find_labels_file(pcap)
                found.append(pcap)
            except FileNotFoundError:
                continue
    return sorted(found, key=lambda p: p.as_posix())


def split_crafted_tuning_heldout(
    pcaps: list[Path],
    seed: int = 42,
) -> tuple[list[Path], list[Path]]:
    """Split unique crafted captures into tuning and held-out sets by capture.

    Keeps the hard benign capture in the held-out set and guarantees at least one
    tunnel-bearing and one benign-only capture in each split when available.
    """
    tunnel_caps: list[Path] = []
    benign_caps: list[Path] = []
    hard_benign: list[Path] = []

    for p in sorted(pcaps, key=lambda item: item.as_posix()):
        labels = load_labels(find_labels_file(p))
        has_tunnel = any(lbl == "tunnel" for lbl in labels.values())
        if "hard_benign" in p.name.lower():
            hard_benign.append(p)
        elif has_tunnel:
            tunnel_caps.append(p)
        else:
            benign_caps.append(p)

    rng = random.Random(seed)
    rng.shuffle(tunnel_caps)
    rng.shuffle(benign_caps)

    n_tune_t = max(1, len(tunnel_caps) // 2) if len(tunnel_caps) >= 2 else len(tunnel_caps)
    n_tune_b = max(1, len(benign_caps) // 2) if len(benign_caps) >= 2 else len(benign_caps)

    tune = sorted(tunnel_caps[:n_tune_t] + benign_caps[:n_tune_b], key=lambda p: p.as_posix())
    held_out = sorted(
        tunnel_caps[n_tune_t:] + benign_caps[n_tune_b:] + hard_benign,
        key=lambda p: p.as_posix(),
    )

    if set(tune) & set(held_out):
        raise AssertionError("Capture overlap detected between tuning and held-out sets.")
    return tune, held_out


def replay_captures(pcaps: list[Path], window_seconds: float = 60.0) -> list[CaptureReplay]:
    """Replay each pcap once through the real detectors without Gate filtering."""
    replays: list[CaptureReplay] = []
    for pcap in sorted(pcaps, key=lambda p: p.as_posix()):
        labels = load_labels(find_labels_file(pcap))
        detectors = default_detectors(window_seconds)
        emitted: list[Detection] = []
        for flow in ReplaySource(pcap).flows():
            for detector in detectors:
                det = detector.analyze(flow)
                if det is not None:
                    emitted.append(det)
        replays.append(CaptureReplay(pcap=pcap, labels=labels, detections=tuple(emitted)))
    return replays


def _gate_alerted_entities(
    detections: tuple[Detection, ...],
    window_seconds: float,
    threshold: float,
    flowsight_threshold: float | None = None,
) -> set[tuple[str, str]]:
    gate = Gate(
        window_seconds=window_seconds,
        threshold=threshold,
        flowsight_threshold=flowsight_threshold,
    )
    alerted: set[tuple[str, str]] = set()
    for det in detections:
        alert = gate.feed(det)
        if alert is not None:
            alerted.add((alert.entity.src_ip, alert.entity.dst_ip))
    return alerted


def evaluate_at_threshold(
    replays: list[CaptureReplay],
    threshold: float,
    window_seconds: float = 60.0,
    flowsight_threshold: float | None = None,
) -> dict[str, SweepRow]:
    """Evaluate CoverTrace, FlowSight, and the Gate at one CoverTrace bar.

    FlowSight uses its own bar when given (ADR 0003 addendum), else the same bar.
    """
    fs_bar = threshold if flowsight_threshold is None else flowsight_threshold
    y_true: list[int] = []
    preds: dict[str, list[int]] = {t: [] for t in TARGETS}

    for cap in replays:
        by_entity: dict[tuple[str, str], dict[str, float]] = defaultdict(
            lambda: {TARGET_COVERTRACE: 0.0, TARGET_FLOWSIGHT: 0.0}
        )
        for det in cap.detections:
            key = (det.entity.src_ip, det.entity.dst_ip)
            by_entity[key][det.source] = max(by_entity[key][det.source], det.score)

        gate_hits = _gate_alerted_entities(
            cap.detections, window_seconds, threshold, flowsight_threshold
        )

        for entity, label in sorted(cap.labels.items()):
            y_true.append(1 if label == "tunnel" else 0)
            preds[TARGET_COVERTRACE].append(
                1 if by_entity[entity][TARGET_COVERTRACE] >= threshold else 0
            )
            preds[TARGET_FLOWSIGHT].append(
                1 if by_entity[entity][TARGET_FLOWSIGHT] >= fs_bar else 0
            )
            preds[TARGET_GATE].append(1 if entity in gate_hits else 0)

    out: dict[str, SweepRow] = {}
    for target in TARGETS:
        yp = preds[target]
        out[target] = SweepRow(
            target=target,
            threshold=fs_bar if target == TARGET_FLOWSIGHT else threshold,
            hits=hits(y_true, yp),
            misses=misses(y_true, yp),
            false_alarms=false_alarms(y_true, yp),
            true_negatives=true_negatives(y_true, yp),
            precision=precision(y_true, yp),
            recall=recall(y_true, yp),
            f1=f1(y_true, yp),
            false_alarm_rate=false_alarm_rate(y_true, yp),
        )
    return out


def sweep_thresholds(
    replays: list[CaptureReplay],
    thresholds: tuple[float, ...] = THRESHOLDS,
    window_seconds: float = 60.0,
) -> dict[str, list[SweepRow]]:
    """Sweep candidate thresholds across all three targets."""
    per_target: dict[str, list[SweepRow]] = {t: [] for t in TARGETS}
    for thr in thresholds:
        res = evaluate_at_threshold(replays, threshold=thr, window_seconds=window_seconds)
        for target in TARGETS:
            per_target[target].append(res[target])
    return per_target


def choose_gate_threshold(tune_sweep: dict[str, list[SweepRow]]) -> float:
    """Select the Gate threshold strictly from the tuning sweep.

    Maximizes Hits, then minimizes False Alarms, then picks the highest qualifying
    threshold.
    """
    gate_rows = tune_sweep[TARGET_GATE]
    best = max(gate_rows, key=lambda r: (r.hits, -r.false_alarms, r.threshold))
    return best.threshold


def equal_hits_table(sweep: dict[str, list[SweepRow]]) -> list[EqualHitRow]:
    """Compare minimum false alarms per target at each distinct hit count."""
    hit_levels = sorted({r.hits for rows in sweep.values() for r in rows}, reverse=True)
    result: list[EqualHitRow] = []
    for h in hit_levels:
        for target in TARGETS:
            matching = [r for r in sweep[target] if r.hits == h]
            if not matching:
                result.append(
                    EqualHitRow(
                        hits=h,
                        target=target,
                        threshold=None,
                        false_alarms=None,
                        true_negatives=None,
                        far=None,
                    )
                )
            else:
                best = min(matching, key=lambda r: (r.false_alarms, -r.threshold))
                result.append(
                    EqualHitRow(
                        hits=h,
                        target=target,
                        threshold=best.threshold,
                        false_alarms=best.false_alarms,
                        true_negatives=best.true_negatives,
                        far=best.false_alarm_rate,
                    )
                )
    return result


def collect_entity_scores(
    replays: list[CaptureReplay],
    window_seconds: float = 60.0,
) -> tuple[list[int], dict[str, list[float]]]:
    """Return ground-truth binary labels and per-entity scores for ROC plotting."""
    y_true: list[int] = []
    scores: dict[str, list[float]] = {t: [] for t in TARGETS}

    for cap in replays:
        by_entity: dict[tuple[str, str], dict[str, float]] = defaultdict(
            lambda: {TARGET_COVERTRACE: 0.0, TARGET_FLOWSIGHT: 0.0}
        )
        for det in cap.detections:
            key = (det.entity.src_ip, det.entity.dst_ip)
            by_entity[key][det.source] = max(by_entity[key][det.source], det.score)

        gate_max_thr: dict[tuple[str, str], float] = {}
        for thr in THRESHOLDS:
            for ent in _gate_alerted_entities(cap.detections, window_seconds, thr):
                gate_max_thr[ent] = max(gate_max_thr.get(ent, 0.0), thr)

        for entity, label in sorted(cap.labels.items()):
            y_true.append(1 if label == "tunnel" else 0)
            scores[TARGET_COVERTRACE].append(by_entity[entity][TARGET_COVERTRACE])
            scores[TARGET_FLOWSIGHT].append(by_entity[entity][TARGET_FLOWSIGHT])
            scores[TARGET_GATE].append(gate_max_thr.get(entity, 0.0))

    return y_true, scores


def _fmt_ratio(mr: MetricRatio | None) -> str:
    if mr is None or mr.ratio is None:
        return "n/a" if mr is None else f"n/a ({mr.numerator}/{mr.denominator})"
    return f"{mr.ratio:.4f} ({mr.numerator}/{mr.denominator})"


def write_comparison_csv(
    path: Path,
    dataset_type: str,
    seed: int,
    chosen_threshold: float,
    tuning_captures: list[Path],
    evaluated_captures: list[Path],
    sweep: dict[str, list[SweepRow]],
    note: str,
) -> None:
    """Write deterministic threshold-sweep comparison CSV for one dataset kind."""
    path.parent.mkdir(parents=True, exist_ok=True)
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "dataset_type",
            "data_label",
            "seed",
            "chosen_gate_threshold",
            "is_chosen_threshold",
            "target",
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
            "tuning_captures",
            "evaluated_captures",
            "note",
        ]
    )
    tune_str = ";".join(p.as_posix() for p in tuning_captures)
    eval_str = ";".join(p.as_posix() for p in evaluated_captures)
    data_label = "synthetic" if dataset_type == "crafted" else "real"

    for target in TARGETS:
        for row in sweep[target]:
            writer.writerow(
                [
                    dataset_type,
                    data_label,
                    seed,
                    f"{chosen_threshold:.2f}",
                    "yes" if row.threshold == chosen_threshold else "no",
                    row.target,
                    f"{row.threshold:.2f}",
                    row.hits,
                    row.misses,
                    row.false_alarms,
                    row.true_negatives,
                    f"{row.precision.ratio:.4f}" if row.precision.ratio is not None else "",
                    f"{row.precision.numerator}/{row.precision.denominator}",
                    f"{row.recall.ratio:.4f}" if row.recall.ratio is not None else "",
                    f"{row.recall.numerator}/{row.recall.denominator}",
                    f"{row.f1.ratio:.4f}" if row.f1.ratio is not None else "",
                    f"{row.f1.numerator}/{row.f1.denominator}",
                    (
                        f"{row.false_alarm_rate.ratio:.4f}"
                        if row.false_alarm_rate.ratio is not None
                        else ""
                    ),
                    f"{row.false_alarm_rate.numerator}/{row.false_alarm_rate.denominator}",
                    tune_str,
                    eval_str,
                    note,
                ]
            )
    path.write_text(buf.getvalue(), encoding="utf-8")


def write_equal_hits_csv(
    path: Path,
    dataset_type: str,
    seed: int,
    rows: list[EqualHitRow],
) -> None:
    """Write deterministic equal-hits false-alarm comparison CSV."""
    path.parent.mkdir(parents=True, exist_ok=True)
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "dataset_type",
            "data_label",
            "seed",
            "hits",
            "target",
            "threshold",
            "false_alarms",
            "true_negatives",
            "false_alarm_rate",
            "false_alarm_rate_raw",
        ]
    )
    data_label = "synthetic" if dataset_type == "crafted" else "real"
    for r in rows:
        writer.writerow(
            [
                dataset_type,
                data_label,
                seed,
                r.hits,
                r.target,
                f"{r.threshold:.2f}" if r.threshold is not None else "",
                r.false_alarms if r.false_alarms is not None else "",
                r.true_negatives if r.true_negatives is not None else "",
                f"{r.far.ratio:.4f}" if r.far and r.far.ratio is not None else "",
                f"{r.far.numerator}/{r.far.denominator}" if r.far is not None else "",
            ]
        )
    path.write_text(buf.getvalue(), encoding="utf-8")


def render_roc_svg(
    target: str,
    pts: list[tuple[float, float]],
    auc_val: float | None,
    dataset_label: str,
) -> str:
    """Render a deterministic standalone SVG ROC plot without external libraries."""
    width, height = 420, 360
    pad_l, pad_r, pad_t, pad_b = 58, 24, 44, 50
    pw = width - pad_l - pad_r
    ph = height - pad_t - pad_b

    def sx(x: float) -> float:
        return pad_l + x * pw

    def sy(y: float) -> float:
        return pad_t + (1.0 - y) * ph

    auc_txt = f"{auc_val:.4f}" if auc_val is not None else "n/a"
    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '  <rect width="100%" height="100%" fill="#ffffff"/>',
        f'  <text x="{width / 2:.1f}" y="24" text-anchor="middle" font-family="Arial, sans-serif" font-size="14" font-weight="bold" fill="#111827">ROC: {target} ({dataset_label}, AUC={auc_txt})</text>',
        f'  <rect x="{pad_l}" y="{pad_t}" width="{pw}" height="{ph}" fill="#f9fafb" stroke="#9ca3af" stroke-width="1"/>',
        f'  <line x1="{sx(0):.1f}" y1="{sy(0):.1f}" x2="{sx(1):.1f}" y2="{sy(1):.1f}" stroke="#9ca3af" stroke-dasharray="5,5" stroke-width="1"/>',
    ]

    for tick in (0.0, 0.25, 0.5, 0.75, 1.0):
        tx = sx(tick)
        ty = sy(tick)
        lines.append(
            f'  <text x="{tx:.1f}" y="{pad_t + ph + 18}" text-anchor="middle" font-family="Arial, sans-serif" font-size="10" fill="#374151">{tick:.2f}</text>'
        )
        lines.append(
            f'  <text x="{pad_l - 8}" y="{ty + 3:.1f}" text-anchor="end" font-family="Arial, sans-serif" font-size="10" fill="#374151">{tick:.2f}</text>'
        )

    lines.append(
        f'  <text x="{pad_l + pw / 2:.1f}" y="{height - 10}" text-anchor="middle" font-family="Arial, sans-serif" font-size="11" fill="#111827">False Positive Rate (FPR)</text>'
    )
    lines.append(
        f'  <text x="16" y="{pad_t + ph / 2:.1f}" text-anchor="middle" font-family="Arial, sans-serif" font-size="11" fill="#111827" transform="rotate(-90 16 {pad_t + ph / 2:.1f})">True Positive Rate (TPR)</text>'
    )

    if pts:
        poly = " ".join(f"{sx(x):.2f},{sy(y):.2f}" for x, y in pts)
        lines.append(
            f'  <polyline fill="none" stroke="#1d4ed8" stroke-width="2.5" points="{poly}"/>'
        )
        for x, y in pts:
            lines.append(f'  <circle cx="{sx(x):.2f}" cy="{sy(y):.2f}" r="3.2" fill="#1d4ed8"/>')

    lines.append("</svg>\n")
    return "\n".join(lines)


def write_summary_markdown(
    path: Path,
    seed: int,
    chosen_threshold: float,
    ct_bar: float,
    fs_bar: float,
    tuning_captures: list[Path],
    crafted_heldout: list[Path],
    crafted_eval: dict[str, SweepRow],
    crafted_eq: list[EqualHitRow],
    real_pcaps: list[Path],
    real_eval: dict[str, SweepRow] | None,
    real_eq: list[EqualHitRow],
    aucs: dict[str, float | None],
) -> None:
    """Write a readable markdown report summarizing crafted and real comparisons."""
    lines = [
        "# Gate vs. Single-Detector Evaluation Summary (#88)",
        "",
        f"- **Seed:** `{seed}`",
        f"- **Gate bars used for the tables (configured, ADR 0003 addendum):** CoverTrace `{ct_bar:.2f}`, FlowSight `{fs_bar:.2f}`",
        f"- **Single bar the tuning sweep would pick (sweep and ROC files only):** `{chosen_threshold:.2f}`",
        f"- **Tuning Set ({len(tuning_captures)} captures):** "
        + ", ".join(f"`{p.as_posix()}`" for p in tuning_captures),
        "",
        "## 1. Crafted Held-Out Results (Synthetic, Includes Hard Benign)",
        "",
        "> **Note:** " + CRAFTED_CAVEAT,
        "",
        "- **Held-out captures:** " + ", ".join(f"`{p.as_posix()}`" for p in crafted_heldout),
        "",
        "| Target | Threshold | Hits | Misses | False Alarms | True Negatives | Precision | Recall | F1 | FAR | Crafted AUC |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for target in TARGETS:
        r = crafted_eval[target]
        auc_s = f"{aucs[target]:.4f}" if aucs[target] is not None else "n/a"
        lines.append(
            f"| {target} | {r.threshold:.2f} | {r.hits} | {r.misses} | {r.false_alarms} | "
            f"{r.true_negatives} | {_fmt_ratio(r.precision)} | {_fmt_ratio(r.recall)} | "
            f"{_fmt_ratio(r.f1)} | {_fmt_ratio(r.false_alarm_rate)} | {auc_s} |"
        )

    lines.extend(
        [
            "",
            "### Crafted Equal-Hits False Alarm Comparison",
            "",
            "| Target Hits | Detector / Gate | Threshold | False Alarms | True Negatives | FAR |",
            "|---|---|---|---|---|---|",
        ]
    )
    for row in crafted_eq:
        thr = f"{row.threshold:.2f}" if row.threshold is not None else "not reached"
        fa = str(row.false_alarms) if row.false_alarms is not None else "n/a"
        tn = str(row.true_negatives) if row.true_negatives is not None else "n/a"
        lines.append(f"| {row.hits} | {row.target} | {thr} | {fa} | {tn} | {_fmt_ratio(row.far)} |")

    lines.extend(["", "## 2. Real Tool-Generated Results (`data/test/`)", ""])
    if real_eval is not None:
        lines.append("- **Captures:** " + ", ".join(f"`{p.as_posix()}`" for p in real_pcaps))
        lines.append(
            "- **Note:** All `data/test/` captures, tune and test sets together (not a clean test; see `data/MANIFEST.md` for the split). `CIC-Bell-DNS-EXF-2021` is excluded because `ReplaySource` drops its raw UDP/53 queries. Evaluated at the configured Gate bars."
        )
        lines.extend(
            [
                "",
                "| Target | Threshold | Hits | Misses | False Alarms | True Negatives | Precision | Recall | F1 | FAR |",
                "|---|---|---|---|---|---|---|---|---|---|",
            ]
        )
        for target in TARGETS:
            r = real_eval[target]
            lines.append(
                f"| {target} | {r.threshold:.2f} | {r.hits} | {r.misses} | {r.false_alarms} | "
                f"{r.true_negatives} | {_fmt_ratio(r.precision)} | {_fmt_ratio(r.recall)} | "
                f"{_fmt_ratio(r.f1)} | {_fmt_ratio(r.false_alarm_rate)} |"
            )
        lines.extend(
            [
                "",
                "### Real Equal-Hits False Alarm Comparison",
                "",
                "| Target Hits | Detector / Gate | Threshold | False Alarms | True Negatives | FAR |",
                "|---|---|---|---|---|---|",
            ]
        )
        for row in real_eq:
            thr = f"{row.threshold:.2f}" if row.threshold is not None else "not reached"
            fa = str(row.false_alarms) if row.false_alarms is not None else "n/a"
            tn = str(row.true_negatives) if row.true_negatives is not None else "n/a"
            lines.append(
                f"| {row.hits} | {row.target} | {thr} | {fa} | {tn} | {_fmt_ratio(row.far)} |"
            )
    else:
        lines.append("- No real labelled captures found.")

    lines.extend(
        [
            "",
            "## 3. ROC Plots",
            "- `roc_covertrace.svg`",
            "- `roc_flowsight.svg`",
            "- `roc_gate.svg`",
            "",
        ]
    )
    path.write_text("\n".join(lines), encoding="utf-8")


def run_comparison(
    crafted_dirs: list[Path] | None = None,
    real_dirs: list[Path] | None = None,
    output_dir: Path = Path("eval/results"),
    seed: int = 42,
    window_seconds: float = 60.0,
) -> dict:
    """Run full Gate vs single-detector comparison and write all tables & SVG ROC plots."""
    output_dir.mkdir(parents=True, exist_ok=True)
    settings = load_settings()
    ct_bar, fs_bar = settings.gate_threshold, settings.gate_flowsight_threshold
    crafted_pcaps = discover_unique_crafted_pcaps(crafted_dirs)
    if len(crafted_pcaps) < 2:
        raise ValueError("Need at least 2 unique labelled crafted pcaps for tuning and held-out.")

    tuning_pcaps, heldout_pcaps = split_crafted_tuning_heldout(crafted_pcaps, seed=seed)
    tune_replays = replay_captures(tuning_pcaps, window_seconds=window_seconds)
    heldout_replays = replay_captures(heldout_pcaps, window_seconds=window_seconds)

    tune_sweep = sweep_thresholds(tune_replays, window_seconds=window_seconds)
    chosen_threshold = choose_gate_threshold(tune_sweep)

    crafted_sweep = sweep_thresholds(heldout_replays, window_seconds=window_seconds)
    crafted_at_chosen = evaluate_at_threshold(
        heldout_replays,
        threshold=ct_bar,
        window_seconds=window_seconds,
        flowsight_threshold=fs_bar,
    )
    crafted_eq = equal_hits_table(crafted_sweep)

    y_crafted, crafted_scores = collect_entity_scores(
        heldout_replays, window_seconds=window_seconds
    )
    crafted_aucs = {t: auc(y_crafted, crafted_scores[t]) for t in TARGETS}
    for target in TARGETS:
        pts = roc_points(y_crafted, crafted_scores[target])
        svg = render_roc_svg(target, pts, crafted_aucs[target], "crafted held-out")
        (output_dir / f"roc_{target}.svg").write_text(svg, encoding="utf-8")

    crafted_csv = output_dir / "gate_crafted_comparison.csv"
    crafted_eq_csv = output_dir / "gate_equal_hits_crafted.csv"
    write_comparison_csv(
        crafted_csv,
        dataset_type="crafted",
        seed=seed,
        chosen_threshold=chosen_threshold,
        tuning_captures=tuning_pcaps,
        evaluated_captures=heldout_pcaps,
        sweep=crafted_sweep,
        note=CRAFTED_CAVEAT,
    )
    write_equal_hits_csv(crafted_eq_csv, "crafted", seed, crafted_eq)

    real_pcaps = discover_real_pcaps(real_dirs)
    real_at_chosen: dict[str, SweepRow] | None = None
    real_eq: list[EqualHitRow] = []
    if real_pcaps:
        real_replays = replay_captures(real_pcaps, window_seconds=window_seconds)
        real_sweep = sweep_thresholds(real_replays, window_seconds=window_seconds)
        real_at_chosen = evaluate_at_threshold(
            real_replays,
            threshold=ct_bar,
            window_seconds=window_seconds,
            flowsight_threshold=fs_bar,
        )
        real_eq = equal_hits_table(real_sweep)
        real_csv = output_dir / "gate_real_comparison.csv"
        real_eq_csv = output_dir / "gate_equal_hits_real.csv"
        write_comparison_csv(
            real_csv,
            dataset_type="real",
            seed=seed,
            chosen_threshold=chosen_threshold,
            tuning_captures=tuning_pcaps,
            evaluated_captures=real_pcaps,
            sweep=real_sweep,
            note="tool-generated dnscat2 and dig benign captures; CIC-Bell excluded (unparsed DNS queries)",
        )
        write_equal_hits_csv(real_eq_csv, "real", seed, real_eq)

    summary_md = output_dir / "gate_comparison_summary.md"
    write_summary_markdown(
        path=summary_md,
        seed=seed,
        chosen_threshold=chosen_threshold,
        ct_bar=ct_bar,
        fs_bar=fs_bar,
        tuning_captures=tuning_pcaps,
        crafted_heldout=heldout_pcaps,
        crafted_eval=crafted_at_chosen,
        crafted_eq=crafted_eq,
        real_pcaps=real_pcaps,
        real_eval=real_at_chosen,
        real_eq=real_eq,
        aucs=crafted_aucs,
    )

    return {
        "seed": seed,
        "chosen_threshold": chosen_threshold,
        "tuning_captures": tuning_pcaps,
        "heldout_captures": heldout_pcaps,
        "real_captures": real_pcaps,
        "crafted_eval": crafted_at_chosen,
        "real_eval": real_at_chosen,
        "crafted_aucs": crafted_aucs,
        "summary_path": summary_md,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="eval.gate_comparison",
        description="Compare CoverTrace, FlowSight, and the Gate across thresholds (#88).",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--window", type=float, default=60.0)
    parser.add_argument("--output-dir", type=Path, default=Path("eval/results"))
    parser.add_argument("--crafted-dir", type=Path, action="append", default=None)
    parser.add_argument("--real-dir", type=Path, action="append", default=None)
    args = parser.parse_args(argv)

    res = run_comparison(
        crafted_dirs=args.crafted_dir,
        real_dirs=args.real_dir,
        output_dir=args.output_dir,
        seed=args.seed,
        window_seconds=args.window,
    )
    print(f"Chosen Gate threshold (from tuning set): {res['chosen_threshold']:.2f}")
    print("Tuning set:", ", ".join(p.as_posix() for p in res["tuning_captures"]))
    print(f"Note: {CRAFTED_CAVEAT}")
    print(f"Wrote summary and ROC plots to: {args.output_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
