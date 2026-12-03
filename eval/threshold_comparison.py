"""Compare CoverTrace fixed 3.5-bit entropy limit with the learned Baseline limit (#89).

Evaluates shipped CoverTrace under two configurations across identical captures:
- ``fixed``: adaptive Baseline updates disabled (``baseline_min_labels`` pinned high),
  locking the entropy limit at the static 3.5-bit cutoff.
- ``learned``: shipped adaptive Baseline enabled, warming deterministically on benign
  traffic before evaluating held-out hard benign and tunnel captures.

Keeps crafted captures, seeded CDN-style benign stress streams, and real lab-generated
captures strictly separated, reports raw counts alongside percentages, matches false
alarms at equal hits across candidate score cutoffs, and keeps Demo step 7
(``Threshold compare`` Console view) strictly out of evaluation metrics.
"""

from __future__ import annotations

import argparse
import csv
import io
import random
import sys
from collections import defaultdict
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

from capture.replay import ReplaySource
from contracts.models import Detection, DnsQuery, FlowRecord
from covertrace.detector import CoverTrace, CoverTraceConfig, load_config
from eval.gate_comparison import (
    THRESHOLDS,
    EqualHitRow,
    _fmt_ratio,
    discover_real_pcaps,
    discover_unique_crafted_pcaps,
)
from eval.labels import find_labels_file, load_labels
from eval.metrics import (
    MetricRatio,
    f1,
    false_alarm_rate,
    false_alarms,
    hits,
    misses,
    precision,
    recall,
    true_negatives,
)

MODES: tuple[str, str] = ("fixed", "learned")
DEFAULT_SCORE_CUT: float = 0.70
_BASE32_ALPHABET: str = "abcdefghijklmnopqrstuvwxyz234567"

DEMO_STEP7_NOTE: str = (
    "Demo step 7 (Threshold compare in Console: same traffic, two baselines, "
    "two cutoffs) is kept strictly apart and is not reported as an evaluation number."
)
REAL_EXCLUSIONS_NOTE: str = (
    "Evaluated on data/test tool-generated captures (dnscat2 + dig benign); "
    "CIC-Bell-DNS-EXF-2021 excluded (ReplaySource yields empty dns_queries)."
)
CRAFTED_NOTE: str = (
    "Benign captures run before hard_benign and tunnel captures so learned Baseline warms; "
    "isolated per-file tunnel replays remain cold (<50 labels) at 3.5 bits."
)
CDN_STRESS_NOTE: str = (
    "Seeded synthetic CDN-style benign stream with unlisted high-entropy cache-key "
    "subdomains (>3.5 bits, spaced below burst threshold) to exercise fixed vs learned "
    "false-alarm separation at equal hits."
)


@dataclass(frozen=True)
class FlowBundle:
    """Ordered capture or synthetic flow stream with ground-truth entity labels."""

    name: str
    labels: dict[tuple[str, str], str]
    flows: tuple[FlowRecord, ...]


@dataclass(frozen=True)
class ModeReplay:
    """Replayed CoverTrace detections and observed Baseline bounds for one mode."""

    mode: str
    bundles: tuple[FlowBundle, ...]
    detections_by_bundle: dict[str, tuple[Detection, ...]]
    baseline_min: float
    baseline_max: float


@dataclass(frozen=True)
class ThresholdSweepRow:
    """Evaluation metrics for one CoverTrace mode at one score cutoff."""

    mode: str
    threshold: float
    hits: int
    misses: int
    false_alarms: int
    true_negatives: int
    precision: MetricRatio
    recall: MetricRatio
    f1: MetricRatio
    false_alarm_rate: MetricRatio
    entropy_hits: int
    entropy_false_alarms: int
    baseline_min: float
    baseline_max: float


def build_mode_config(mode: str, window_seconds: float = 60.0) -> CoverTraceConfig:
    """Build CoverTraceConfig for ``fixed`` (3.5-bit pinned) or ``learned`` mode."""
    base = replace(load_config(), window_seconds=window_seconds)
    if mode == "fixed":
        return replace(base, baseline_min_labels=10**9)
    if mode == "learned":
        return base
    raise ValueError(f"Unsupported mode: {mode!r}")


def order_captures_for_warmup(pcaps: list[Path], seed: int = 42) -> list[Path]:
    """Order captures deterministically: pure benign warm-up -> hard_benign -> tunnel."""
    benign_warm: list[Path] = []
    hard_benign: list[Path] = []
    tunnel_or_mixed: list[Path] = []

    for pcap in sorted(pcaps, key=lambda p: p.as_posix()):
        labels = load_labels(find_labels_file(pcap))
        has_tunnel = any(lbl == "tunnel" for lbl in labels.values())
        if has_tunnel:
            tunnel_or_mixed.append(pcap)
        elif "hard_benign" in pcap.name.lower():
            hard_benign.append(pcap)
        else:
            benign_warm.append(pcap)

    rng = random.Random(seed)
    rng.shuffle(benign_warm)
    rng.shuffle(hard_benign)
    rng.shuffle(tunnel_or_mixed)
    return benign_warm + hard_benign + tunnel_or_mixed


def load_pcap_bundles(pcaps: list[Path]) -> list[FlowBundle]:
    """Replay pcaps into ordered FlowBundles with ground-truth entity labels."""
    bundles: list[FlowBundle] = []
    for pcap in pcaps:
        labels = load_labels(find_labels_file(pcap))
        flows = tuple(ReplaySource(pcap).flows())
        bundles.append(FlowBundle(name=pcap.as_posix(), labels=labels, flows=flows))
    return bundles


def build_seeded_cdn_stress_bundles(seed: int = 42) -> list[FlowBundle]:
    """Build deterministic seeded warm-up benign, CDN benign, and tunnel flows."""
    rng = random.Random(seed)
    t = datetime(2026, 1, 1, tzinfo=UTC)
    common_words = ("www", "api", "docs", "mail", "static")
    bundles: list[FlowBundle] = []

    # 6 benign warm-up flows (150 queries total > baseline_min_labels=50) combining
    # regular hostnames and moderate CDN-style shard keys so Baseline adapts safely.
    for idx in range(6):
        queries: list[DnsQuery] = []
        for q_idx in range(25):
            if q_idx % 2 == 0:
                lbl = rng.choice(common_words)
            else:
                lbl = "".join(rng.choice(_BASE32_ALPHABET) for _ in range(14))
            queries.append(DnsQuery(ts=t, qname=f"{lbl}.assets-cdn.test.", qtype="A"))
            t += timedelta(seconds=1.0)
        flow = FlowRecord(
            flow_id=f"cdn-warm-{idx}",
            src_ip="10.90.0.1",
            dst_ip="10.90.0.53",
            src_port=50000 + idx,
            dst_port=53,
            proto="udp",
            start_ts=queries[0].ts,
            end_ts=queries[-1].ts,
            pkt_count=len(queries),
            byte_count=len(queries) * 80,
            dns_queries=queries,
        )
        bundles.append(
            FlowBundle(
                name=f"seeded_warm_{idx}",
                labels={("10.90.0.1", "10.90.0.53"): "benign"},
                flows=(flow,),
            )
        )

    # Held-out CDN-style benign host: unlisted 32-char base32 shard keys (>4.1 bits),
    # spaced at 1s so dns-shape burst (20 in 10s) and long-name (>=50 chars) stay quiet.
    cdn_queries: list[DnsQuery] = []
    for _ in range(30):
        lbl = "".join(rng.choice(_BASE32_ALPHABET) for _ in range(32))
        cdn_queries.append(DnsQuery(ts=t, qname=f"{lbl}.cdn.test.", qtype="A"))
        t += timedelta(seconds=1.0)
    cdn_flow = FlowRecord(
        flow_id="cdn-stress-benign",
        src_ip="10.90.1.10",
        dst_ip="10.90.1.53",
        src_port=51000,
        dst_port=53,
        proto="udp",
        start_ts=cdn_queries[0].ts,
        end_ts=cdn_queries[-1].ts,
        pkt_count=len(cdn_queries),
        byte_count=len(cdn_queries) * 84,
        dns_queries=cdn_queries,
    )
    bundles.append(
        FlowBundle(
            name="seeded_cdn_benign",
            labels={("10.90.1.10", "10.90.1.53"): "benign"},
            flows=(cdn_flow,),
        )
    )

    # Held-out DNS tunnel host: high-entropy 44-char labels at 5 queries/sec.
    tun_queries: list[DnsQuery] = []
    for _ in range(30):
        lbl = "".join(rng.choice(_BASE32_ALPHABET) for _ in range(44))
        tun_queries.append(DnsQuery(ts=t, qname=f"{lbl}.exfil-c2.test.", qtype="TXT"))
        t += timedelta(seconds=0.2)
    tun_flow = FlowRecord(
        flow_id="cdn-stress-tunnel",
        src_ip="10.90.2.20",
        dst_ip="10.90.2.53",
        src_port=52000,
        dst_port=53,
        proto="udp",
        start_ts=tun_queries[0].ts,
        end_ts=tun_queries[-1].ts,
        pkt_count=len(tun_queries),
        byte_count=len(tun_queries) * 120,
        dns_queries=tun_queries,
    )
    bundles.append(
        FlowBundle(
            name="seeded_cdn_tunnel",
            labels={("10.90.2.20", "10.90.2.53"): "tunnel"},
            flows=(tun_flow,),
        )
    )
    return bundles


def replay_bundles_sequentially(
    bundles: list[FlowBundle],
    mode: str,
    window_seconds: float = 60.0,
) -> ModeReplay:
    """Run bundles sequentially through one CoverTrace instance to preserve Baseline."""
    detector = CoverTrace(build_mode_config(mode, window_seconds=window_seconds))
    detections_by_bundle: dict[str, tuple[Detection, ...]] = {}
    baseline_values: list[float] = [detector._baseline.threshold]

    for bundle in bundles:
        emitted: list[Detection] = []
        for flow in bundle.flows:
            det = detector.analyze(flow)
            baseline_values.append(detector._baseline.threshold)
            if det is not None:
                emitted.append(det)
        detections_by_bundle[bundle.name] = tuple(emitted)

    return ModeReplay(
        mode=mode,
        bundles=tuple(bundles),
        detections_by_bundle=detections_by_bundle,
        baseline_min=min(baseline_values),
        baseline_max=max(baseline_values),
    )


def _uses_entropy_checker(det: Detection) -> bool:
    return det.label == "dns-high-entropy" or "entropy" in det.features


def evaluate_mode_at_cutoff(replay: ModeReplay, threshold: float) -> ThresholdSweepRow:
    """Evaluate one ModeReplay at a single detection score cutoff."""
    y_true: list[int] = []
    y_pred: list[int] = []
    y_entropy_pred: list[int] = []

    for bundle in replay.bundles:
        max_score: dict[tuple[str, str], float] = defaultdict(float)
        max_entropy_score: dict[tuple[str, str], float] = defaultdict(float)
        for det in replay.detections_by_bundle[bundle.name]:
            key = (det.entity.src_ip, det.entity.dst_ip)
            max_score[key] = max(max_score[key], det.score)
            if _uses_entropy_checker(det):
                max_entropy_score[key] = max(max_entropy_score[key], det.score)

        for entity, label in sorted(bundle.labels.items()):
            y_true.append(1 if label == "tunnel" else 0)
            y_pred.append(1 if max_score[entity] >= threshold else 0)
            y_entropy_pred.append(1 if max_entropy_score[entity] >= threshold else 0)

    return ThresholdSweepRow(
        mode=replay.mode,
        threshold=threshold,
        hits=hits(y_true, y_pred),
        misses=misses(y_true, y_pred),
        false_alarms=false_alarms(y_true, y_pred),
        true_negatives=true_negatives(y_true, y_pred),
        precision=precision(y_true, y_pred),
        recall=recall(y_true, y_pred),
        f1=f1(y_true, y_pred),
        false_alarm_rate=false_alarm_rate(y_true, y_pred),
        entropy_hits=hits(y_true, y_entropy_pred),
        entropy_false_alarms=false_alarms(y_true, y_entropy_pred),
        baseline_min=replay.baseline_min,
        baseline_max=replay.baseline_max,
    )


def sweep_mode(
    replay: ModeReplay,
    thresholds: tuple[float, ...] = THRESHOLDS,
) -> list[ThresholdSweepRow]:
    """Sweep candidate score cutoffs across one ModeReplay."""
    return [evaluate_mode_at_cutoff(replay, thr) for thr in thresholds]


def compute_equal_hits(sweep: dict[str, list[ThresholdSweepRow]]) -> list[EqualHitRow]:
    """Compare minimum false alarms achieved by each mode at every matched hit count."""
    hit_levels = sorted({r.hits for rows in sweep.values() for r in rows}, reverse=True)
    result: list[EqualHitRow] = []
    for h in hit_levels:
        for mode in MODES:
            matching = [r for r in sweep[mode] if r.hits == h]
            if not matching:
                result.append(
                    EqualHitRow(
                        hits=h,
                        target=mode,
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
                        target=mode,
                        threshold=best.threshold,
                        false_alarms=best.false_alarms,
                        true_negatives=best.true_negatives,
                        far=best.false_alarm_rate,
                    )
                )
    return result


def write_track_csv(
    path: Path,
    dataset_type: str,
    seed: int,
    bundle_names: list[str],
    sweep: dict[str, list[ThresholdSweepRow]],
    note: str,
) -> None:
    """Write fixed-vs-learned cutoff sweep CSV with raw counts for one dataset track."""
    path.parent.mkdir(parents=True, exist_ok=True)
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "dataset_type",
            "data_label",
            "seed",
            "mode",
            "score_cut",
            "baseline_threshold_min",
            "baseline_threshold_max",
            "hits",
            "misses",
            "false_alarms",
            "true_negatives",
            "entropy_checker_hits",
            "entropy_checker_false_alarms",
            "precision",
            "precision_raw",
            "recall",
            "recall_raw",
            "f1",
            "f1_raw",
            "false_alarm_rate",
            "false_alarm_rate_raw",
            "evaluated_bundles",
            "note",
            "demo_step7_guard",
        ]
    )
    data_label = "real" if dataset_type == "real" else "synthetic"
    bundles_str = ";".join(bundle_names)
    for mode in MODES:
        for row in sweep[mode]:
            writer.writerow(
                [
                    dataset_type,
                    data_label,
                    seed,
                    row.mode,
                    f"{row.threshold:.2f}",
                    f"{row.baseline_min:.3f}",
                    f"{row.baseline_max:.3f}",
                    row.hits,
                    row.misses,
                    row.false_alarms,
                    row.true_negatives,
                    row.entropy_hits,
                    row.entropy_false_alarms,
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
                    bundles_str,
                    note,
                    DEMO_STEP7_NOTE,
                ]
            )
    path.write_bytes(buf.getvalue().encode("utf-8"))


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
            "seed",
            "hits",
            "mode",
            "score_cut",
            "false_alarms",
            "true_negatives",
            "false_alarm_rate",
            "false_alarm_rate_raw",
            "demo_step7_guard",
        ]
    )
    for row in rows:
        writer.writerow(
            [
                dataset_type,
                seed,
                row.hits,
                row.target,
                f"{row.threshold:.2f}" if row.threshold is not None else "",
                row.false_alarms if row.false_alarms is not None else "",
                row.true_negatives if row.true_negatives is not None else "",
                f"{row.far.ratio:.4f}" if row.far and row.far.ratio is not None else "",
                f"{row.far.numerator}/{row.far.denominator}" if row.far else "",
                DEMO_STEP7_NOTE,
            ]
        )
    path.write_bytes(buf.getvalue().encode("utf-8"))


def _append_track_markdown(
    lines: list[str],
    title: str,
    note: str,
    default_rows: dict[str, ThresholdSweepRow],
    eq_rows: list[EqualHitRow],
) -> None:
    lines.extend([f"## {title}", "", f"- Note: {note}", ""])
    lines.extend(
        [
            f"### Fixed vs Learned at default score_cut = {DEFAULT_SCORE_CUT:.2f}",
            "",
            "| Mode | Baseline bits (min..max) | Hits | Misses | FA | TN | "
            "Entropy Hits | Entropy FA | Precision | Recall | FAR |",
            "|---|---|---:|---:|---:|---:|---:|---:|---|---|---|",
        ]
    )
    for mode in MODES:
        r = default_rows[mode]
        lines.append(
            f"| {r.mode} | {r.baseline_min:.3f}..{r.baseline_max:.3f} | "
            f"{r.hits} | {r.misses} | {r.false_alarms} | {r.true_negatives} | "
            f"{r.entropy_hits} | {r.entropy_false_alarms} | "
            f"{_fmt_ratio(r.precision)} | {_fmt_ratio(r.recall)} | "
            f"{_fmt_ratio(r.false_alarm_rate)} |"
        )
    lines.extend(
        [
            "",
            "### False alarms at equal hits across swept score_cut",
            "",
            "| Hits | Mode | Score cut | False alarms | TN | FAR |",
            "|---:|---|---:|---:|---:|---|",
        ]
    )
    for row in eq_rows:
        cut = f"{row.threshold:.2f}" if row.threshold is not None else "not reached"
        fa = str(row.false_alarms) if row.false_alarms is not None else "n/a"
        tn = str(row.true_negatives) if row.true_negatives is not None else "n/a"
        lines.append(f"| {row.hits} | {row.target} | {cut} | {fa} | {tn} | {_fmt_ratio(row.far)} |")
    lines.append("")


def write_summary_markdown(
    path: Path,
    seed: int,
    track_results: list[tuple[str, str, dict[str, ThresholdSweepRow], list[EqualHitRow]]],
) -> None:
    """Write standalone fixed-vs-learned comparison Markdown report."""
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Fixed 3.5-bit Limit vs Learned Baseline Comparison (#89)",
        "",
        f"- Seed: `{seed}`",
        f"- Demo guard: {DEMO_STEP7_NOTE}",
        "",
    ]
    for title, note, default_rows, eq_rows in track_results:
        _append_track_markdown(lines, title, note, default_rows, eq_rows)
    path.write_bytes("\n".join(lines).encode("utf-8"))


def _evaluate_track(
    bundles: list[FlowBundle],
    dataset_type: str,
    title: str,
    note: str,
    seed: int,
    window_seconds: float,
    output_dir: Path,
) -> dict:
    replays = {
        mode: replay_bundles_sequentially(bundles, mode=mode, window_seconds=window_seconds)
        for mode in MODES
    }
    sweep = {mode: sweep_mode(replays[mode]) for mode in MODES}
    default_rows = {
        mode: evaluate_mode_at_cutoff(replays[mode], threshold=DEFAULT_SCORE_CUT) for mode in MODES
    }
    eq_rows = compute_equal_hits(sweep)
    bundle_names = [b.name for b in bundles]

    write_track_csv(
        output_dir / f"threshold_{dataset_type}_comparison.csv",
        dataset_type=dataset_type,
        seed=seed,
        bundle_names=bundle_names,
        sweep=sweep,
        note=note,
    )
    write_equal_hits_csv(
        output_dir / f"threshold_equal_hits_{dataset_type}.csv",
        dataset_type=dataset_type,
        seed=seed,
        rows=eq_rows,
    )
    return {
        "dataset_type": dataset_type,
        "title": title,
        "note": note,
        "bundle_names": bundle_names,
        "sweep": sweep,
        "default_rows": default_rows,
        "equal_hits": eq_rows,
    }


def run_threshold_comparison(
    crafted_dirs: list[Path] | None = None,
    real_dirs: list[Path] | None = None,
    output_dir: Path = Path("eval/results"),
    seed: int = 42,
    window_seconds: float = 60.0,
) -> dict:
    """Run fixed-vs-learned comparison separately on crafted, CDN stress, and real data."""
    output_dir.mkdir(parents=True, exist_ok=True)
    summary_tracks: list[tuple[str, str, dict[str, ThresholdSweepRow], list[EqualHitRow]]] = []
    results_by_track: dict[str, dict] = {}

    crafted_pcaps = discover_unique_crafted_pcaps(crafted_dirs)
    if crafted_pcaps:
        ordered_crafted = order_captures_for_warmup(crafted_pcaps, seed=seed)
        crafted_bundles = load_pcap_bundles(ordered_crafted)
        crafted_res = _evaluate_track(
            bundles=crafted_bundles,
            dataset_type="crafted",
            title="1. Committed Crafted Captures",
            note=CRAFTED_NOTE,
            seed=seed,
            window_seconds=window_seconds,
            output_dir=output_dir,
        )
        results_by_track["crafted"] = crafted_res
        summary_tracks.append(
            (
                crafted_res["title"],
                crafted_res["note"],
                crafted_res["default_rows"],
                crafted_res["equal_hits"],
            )
        )

    cdn_bundles = build_seeded_cdn_stress_bundles(seed=seed)
    cdn_res = _evaluate_track(
        bundles=cdn_bundles,
        dataset_type="cdn_stress",
        title="2. Seeded CDN-Style Benign Stress (Crafted)",
        note=CDN_STRESS_NOTE,
        seed=seed,
        window_seconds=window_seconds,
        output_dir=output_dir,
    )
    results_by_track["cdn_stress"] = cdn_res
    summary_tracks.append(
        (cdn_res["title"], cdn_res["note"], cdn_res["default_rows"], cdn_res["equal_hits"])
    )

    real_pcaps = discover_real_pcaps(real_dirs)
    if real_pcaps:
        ordered_real = order_captures_for_warmup(real_pcaps, seed=seed)
        real_bundles = load_pcap_bundles(ordered_real)
        real_res = _evaluate_track(
            bundles=real_bundles,
            dataset_type="real",
            title="3. Committed Real Captures",
            note=REAL_EXCLUSIONS_NOTE,
            seed=seed,
            window_seconds=window_seconds,
            output_dir=output_dir,
        )
        results_by_track["real"] = real_res
        summary_tracks.append(
            (real_res["title"], real_res["note"], real_res["default_rows"], real_res["equal_hits"])
        )

    summary_path = output_dir / "threshold_comparison_summary.md"
    write_summary_markdown(summary_path, seed=seed, track_results=summary_tracks)
    return {"seed": seed, "tracks": results_by_track, "summary_path": summary_path}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="eval.threshold_comparison",
        description="Compare CoverTrace fixed 3.5-bit limit vs learned Baseline (#89).",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--window", type=float, default=60.0)
    parser.add_argument("--output-dir", type=Path, default=Path("eval/results"))
    parser.add_argument("--crafted-dir", type=Path, action="append", default=None)
    parser.add_argument("--real-dir", type=Path, action="append", default=None)
    args = parser.parse_args(argv)

    res = run_threshold_comparison(
        crafted_dirs=args.crafted_dir,
        real_dirs=args.real_dir,
        output_dir=args.output_dir,
        seed=args.seed,
        window_seconds=args.window,
    )
    print(f"Threshold comparison complete (seed={res['seed']}).")
    print(f"Summary: {res['summary_path'].as_posix()}")
    print(f"Note: {DEMO_STEP7_NOTE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
