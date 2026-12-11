"""Measure the closed loop before and after an approved MimicNet Rule (#90).

Runs the scripted attacker session against MimicNet's in-process SSH-like shell,
approves the extracted CoverTrace Rules, and measures flows, elapsed seconds to first
Detection, and score before vs after Rule activation. Also verifies zero Rule hits across
benign captures and shows that a different-domain tunnel is not caught by the Rules.
"""

from __future__ import annotations

import argparse
import csv
import io
import random
import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from backend.gkmkb.gate import Gate
from backend.gkmkb.pipeline import default_detectors, gate_bars, stream
from backend.gkmkb.settings import load_settings
from capture.replay import ReplaySource
from contracts.models import Detection, DnsQuery, FlowRecord, HoneypotSession, Rule
from eval.gate_comparison import discover_real_pcaps, discover_unique_crafted_pcaps
from eval.labels import find_labels_file, load_labels
from eval.mitre import tag_events
from mimicnet.honeypot import Settings, play
from mimicnet.rules import rules_from

DEFAULT_GATE_THRESHOLD: float = load_settings().gate_threshold  # the CoverTrace bar
_BASE32_ALPHABET: str = "abcdefghijklmnopqrstuvwxyz234567"

ATTACKER_SCRIPT_NOTE: str = (
    "Attacker disclosure: the honeypot session uses our fixed team-authored "
    "SCRIPTED_ATTACKER commands (no real attacker traffic)."
)
RULE_SCORE_NOTE: str = (
    "Score note: a CoverTrace Rule hit scores 1.0 by design on the matching FlowRecord."
)
DIFFERENT_DOMAIN_LIMIT_NOTE: str = (
    "Limit: approved IoC Rules match only the extracted tunnel domain suffix "
    "(t.example.test) or attacker source IP (192.0.2.50) and do not catch a tunnel "
    "on a different domain."
)


@dataclass(frozen=True)
class TunnelMeasurement:
    """Before/after detection timing, flow count, and score for one tunnel replay."""

    dataset_name: str
    dataset_type: str
    condition: str
    target_entity: tuple[str, str]
    total_flows: int
    flows_to_first_detection: int | None
    tunnel_flows_to_first_detection: int | None
    seconds_from_tunnel_start: float | None
    seconds_from_capture_start: float | None
    score: float
    label: str
    rule_hits: int
    caught_at_gate: bool


@dataclass(frozen=True)
class BenignCheckRow:
    """Benign replay verification row showing zero Rule hits."""

    dataset_name: str
    dataset_type: str
    total_flows: int
    total_covertrace_detections: int
    rule_hits: int
    false_alarms_at_gate: int


@dataclass(frozen=True)
class LimitCheckRow:
    """Different-domain tunnel check demonstrating IoC Rule non-generalization."""

    dataset_name: str
    dataset_type: str
    domain: str
    total_flows: int
    rule_hits: int
    total_covertrace_detections: int
    max_score: float
    caught_at_gate: bool
    limit_note: str


def run_scripted_session(seed: int = 42) -> tuple[HoneypotSession, list[Rule]]:
    """Run scripted attacker via MimicNet in-process shell and normalize IDs by seed."""
    raw_session = play(alert_id=f"eval-closed-loop-{seed}", settings=Settings(banner_seed=seed))
    seed_slug = f"session-seed-{seed}"
    session = raw_session.model_copy(
        update={
            "session_id": seed_slug,
            "mitre": tag_events(raw_session.events),
        }
    )
    proposed = rules_from(session)
    approved = [r.model_copy(update={"status": "active"}) for r in proposed]
    return session, approved


def build_multiflow_tunnel_flows(
    domain: str,
    src_ip: str,
    n_flows: int,
    seed: int = 42,
    gap_seconds: float = 0.5,
) -> list[FlowRecord]:
    """Build deterministic ephemeral-port 1-query-per-flow DNS tunnel FlowRecords."""
    rng = random.Random(seed)
    t = datetime(2026, 2, 1, tzinfo=UTC)
    flows: list[FlowRecord] = []
    for idx in range(n_flows):
        sub = "".join(rng.choice(_BASE32_ALPHABET) for _ in range(32))
        q = DnsQuery(ts=t, qname=f"{sub}.{domain}.", qtype="A")
        flows.append(
            FlowRecord(
                flow_id=f"mf-{domain}-{idx:03d}",
                src_ip=src_ip,
                dst_ip="10.0.0.53",
                src_port=41000 + idx,
                dst_port=53,
                proto="udp",
                start_ts=t,
                end_ts=t,
                pkt_count=1,
                byte_count=96,
                dns_queries=[q],
            )
        )
        t += timedelta(seconds=gap_seconds)
    return flows


def _replay_covertrace(
    flows: list[FlowRecord],
    rules: list[Rule],
    seed: int,
    window_seconds: float = 60.0,
) -> list[tuple[int, Detection]]:
    """Replay FlowRecords with default detectors and return (1-based flow_idx, CoverTrace Det)."""
    detectors = default_detectors(window_seconds, rules=rules)
    gate = Gate(window_seconds, *gate_bars(None))
    indexed_dets: list[tuple[int, Detection]] = []
    for flow_idx, flow in enumerate(flows, start=1):
        for ev in stream([flow], detectors, gate, replay_id=f"eval-{seed}"):
            if isinstance(ev, Detection) and ev.source == "covertrace":
                indexed_dets.append((flow_idx, ev))
    return indexed_dets


def _tunnel_entity_from_pcap(pcap: Path) -> tuple[str, str]:
    labels = load_labels(find_labels_file(pcap))
    for entity, lbl in sorted(labels.items()):
        if lbl == "tunnel":
            return entity
    raise ValueError(f"No tunnel entity labelled in {pcap}")


def _measure_tunnel_flows(
    dataset_name: str,
    dataset_type: str,
    condition: str,
    flows: list[FlowRecord],
    target_entity: tuple[str, str],
    rules: list[Rule],
    seed: int,
    window_seconds: float,
) -> TunnelMeasurement:
    indexed_dets = _replay_covertrace(flows, rules=rules, seed=seed, window_seconds=window_seconds)
    capture_start = min(f.start_ts for f in flows)
    tunnel_flows = [
        (idx, f) for idx, f in enumerate(flows, start=1) if (f.src_ip, f.dst_ip) == target_entity
    ]
    tunnel_start = min(f.start_ts for _, f in tunnel_flows)

    entity_dets = [
        (idx, d) for idx, d in indexed_dets if (d.entity.src_ip, d.entity.dst_ip) == target_entity
    ]
    rule_hits = sum(1 for _, d in entity_dets if d.label.startswith("rule:"))

    if not entity_dets:
        return TunnelMeasurement(
            dataset_name=dataset_name,
            dataset_type=dataset_type,
            condition=condition,
            target_entity=target_entity,
            total_flows=len(flows),
            flows_to_first_detection=None,
            tunnel_flows_to_first_detection=None,
            seconds_from_tunnel_start=None,
            seconds_from_capture_start=None,
            score=0.0,
            label="none",
            rule_hits=0,
            caught_at_gate=False,
        )

    first_idx, first_det = entity_dets[0]
    tunnel_indices = [idx for idx, _ in tunnel_flows]
    tunnel_ordinal = tunnel_indices.index(first_idx) + 1
    max_score = max(d.score for _, d in entity_dets)
    return TunnelMeasurement(
        dataset_name=dataset_name,
        dataset_type=dataset_type,
        condition=condition,
        target_entity=target_entity,
        total_flows=len(flows),
        flows_to_first_detection=first_idx,
        tunnel_flows_to_first_detection=tunnel_ordinal,
        seconds_from_tunnel_start=round((first_det.ts - tunnel_start).total_seconds(), 4),
        seconds_from_capture_start=round((first_det.ts - capture_start).total_seconds(), 4),
        score=round(first_det.score, 4),
        label=first_det.label,
        rule_hits=rule_hits,
        caught_at_gate=max_score >= DEFAULT_GATE_THRESHOLD,
    )


def _benign_pcaps(
    crafted_dirs: list[Path] | None, real_dirs: list[Path] | None
) -> list[tuple[str, Path]]:
    """Return benign DNS captures, excluding single_signal_control which queries t.example.test."""
    out: list[tuple[str, Path]] = []
    for pcap in discover_unique_crafted_pcaps(crafted_dirs):
        if "single_signal_control" in pcap.name.lower():
            continue
        labels = load_labels(find_labels_file(pcap))
        if all(lbl == "benign" for lbl in labels.values()):
            out.append(("crafted", pcap))
    for pcap in discover_real_pcaps(real_dirs):
        labels = load_labels(find_labels_file(pcap))
        if all(lbl == "benign" for lbl in labels.values()):
            out.append(("real", pcap))
    return out


def _evaluate_benign_pcap(
    dataset_type: str,
    pcap: Path,
    rules: list[Rule],
    seed: int,
    window_seconds: float,
) -> BenignCheckRow:
    flows = list(ReplaySource(pcap).flows())
    dets = _replay_covertrace(flows, rules=rules, seed=seed, window_seconds=window_seconds)
    by_entity: dict[tuple[str, str], float] = {}
    for _, d in dets:
        key = (d.entity.src_ip, d.entity.dst_ip)
        by_entity[key] = max(by_entity.get(key, 0.0), d.score)
    rule_hits = sum(1 for _, d in dets if d.label.startswith("rule:"))
    fa = sum(1 for s in by_entity.values() if s >= DEFAULT_GATE_THRESHOLD)
    return BenignCheckRow(
        dataset_name=pcap.as_posix(),
        dataset_type=dataset_type,
        total_flows=len(flows),
        total_covertrace_detections=len(dets),
        rule_hits=rule_hits,
        false_alarms_at_gate=fa,
    )


def _evaluate_different_domain(
    dataset_name: str,
    dataset_type: str,
    domain: str,
    flows: list[FlowRecord],
    target_entity: tuple[str, str],
    rules: list[Rule],
    seed: int,
    window_seconds: float,
) -> LimitCheckRow:
    dets = _replay_covertrace(flows, rules=rules, seed=seed, window_seconds=window_seconds)
    entity_dets = [d for _, d in dets if (d.entity.src_ip, d.entity.dst_ip) == target_entity]
    max_score = round(max((d.score for d in entity_dets), default=0.0), 4)
    rule_hits = sum(1 for d in entity_dets if d.label.startswith("rule:"))
    return LimitCheckRow(
        dataset_name=dataset_name,
        dataset_type=dataset_type,
        domain=domain,
        total_flows=len(flows),
        rule_hits=rule_hits,
        total_covertrace_detections=len(entity_dets),
        max_score=max_score,
        caught_at_gate=max_score >= DEFAULT_GATE_THRESHOLD,
        limit_note=DIFFERENT_DOMAIN_LIMIT_NOTE,
    )


def _write_before_after_csv(path: Path, seed: int, rows: list[TunnelMeasurement]) -> None:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "seed",
            "dataset_name",
            "dataset_type",
            "condition",
            "entity",
            "total_flows",
            "flows_to_first_detection",
            "tunnel_flows_to_first_detection",
            "seconds_from_tunnel_start",
            "seconds_from_capture_start",
            "score",
            "label",
            "rule_hits",
            "caught_at_gate",
            "attacker_disclosure",
            "rule_score_note",
        ]
    )
    for r in rows:
        writer.writerow(
            [
                seed,
                r.dataset_name,
                r.dataset_type,
                r.condition,
                f"{r.target_entity[0]}->{r.target_entity[1]}",
                r.total_flows,
                r.flows_to_first_detection if r.flows_to_first_detection is not None else "",
                (
                    r.tunnel_flows_to_first_detection
                    if r.tunnel_flows_to_first_detection is not None
                    else ""
                ),
                (
                    f"{r.seconds_from_tunnel_start:.4f}"
                    if r.seconds_from_tunnel_start is not None
                    else ""
                ),
                (
                    f"{r.seconds_from_capture_start:.4f}"
                    if r.seconds_from_capture_start is not None
                    else ""
                ),
                f"{r.score:.4f}",
                r.label,
                r.rule_hits,
                "yes" if r.caught_at_gate else "no",
                ATTACKER_SCRIPT_NOTE,
                RULE_SCORE_NOTE,
            ]
        )
    path.write_bytes(buf.getvalue().encode("utf-8"))


def _write_benign_csv(path: Path, seed: int, rows: list[BenignCheckRow]) -> None:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "seed",
            "dataset_name",
            "dataset_type",
            "total_flows",
            "total_covertrace_detections",
            "rule_hits",
            "false_alarms_at_gate",
        ]
    )
    for r in rows:
        writer.writerow(
            [
                seed,
                r.dataset_name,
                r.dataset_type,
                r.total_flows,
                r.total_covertrace_detections,
                r.rule_hits,
                r.false_alarms_at_gate,
            ]
        )
    path.write_bytes(buf.getvalue().encode("utf-8"))


def _write_limit_csv(path: Path, seed: int, rows: list[LimitCheckRow]) -> None:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "seed",
            "dataset_name",
            "dataset_type",
            "domain",
            "total_flows",
            "rule_hits",
            "total_covertrace_detections",
            "max_score",
            "caught_at_gate",
            "limit_note",
        ]
    )
    for r in rows:
        writer.writerow(
            [
                seed,
                r.dataset_name,
                r.dataset_type,
                r.domain,
                r.total_flows,
                r.rule_hits,
                r.total_covertrace_detections,
                f"{r.max_score:.4f}",
                "yes" if r.caught_at_gate else "no",
                r.limit_note,
            ]
        )
    path.write_bytes(buf.getvalue().encode("utf-8"))


def _write_summary_md(
    path: Path,
    seed: int,
    session: HoneypotSession,
    rules: list[Rule],
    before_after: list[TunnelMeasurement],
    benign_rows: list[BenignCheckRow],
    limit_rows: list[LimitCheckRow],
) -> None:
    mitre_str = ", ".join(t.technique_id for t in session.mitre) or "none"
    rules_str = "; ".join(f"{r.rule_id} ({r.match})" for r in rules)
    lines = [
        "# Closed Loop Evaluation: Before vs After an Approved Rule (#90)",
        "",
        f"- Seed: `{seed}`",
        f"- Session: `{session.session_id}` (service=`{session.service}`, mitre=`{mitre_str}`)",
        f"- Approved Rules: `{rules_str}`",
        f"- {ATTACKER_SCRIPT_NOTE}",
        f"- {RULE_SCORE_NOTE}",
        "",
        "## 1. Before vs After Approved Rule",
        "",
        "| Dataset | Type | Condition | Tunnel Flows to 1st Det | Pcap Flows | "
        "Seconds (from tunnel start) | Score | Label | Rule Hits |",
        "|---|---|---|---:|---:|---:|---:|---|---:|",
    ]
    for r in before_after:
        tf = (
            str(r.tunnel_flows_to_first_detection)
            if r.tunnel_flows_to_first_detection is not None
            else "n/a"
        )
        pf = str(r.flows_to_first_detection) if r.flows_to_first_detection is not None else "n/a"
        sec = (
            f"{r.seconds_from_tunnel_start:.4f}"
            if r.seconds_from_tunnel_start is not None
            else "n/a"
        )
        lines.append(
            f"| {r.dataset_name} | {r.dataset_type} | {r.condition} | {tf} | {pf} | "
            f"{sec} | {r.score:.4f} | {r.label} | {r.rule_hits} |"
        )

    lines.extend(
        [
            "",
            "## 2. Benign Replay with Active Rules",
            "",
            "- Note: `single_signal_control.pcap` is excluded here because it intentionally sends "
            "8 low-count queries to the attacker suffix `t.example.test`.",
            "",
            "| Dataset | Type | Flows | CoverTrace Detections | Rule Hits | False Alarms (>=0.70) |",
            "|---|---|---:|---:|---:|---:|",
        ]
    )
    for b in benign_rows:
        lines.append(
            f"| {b.dataset_name} | {b.dataset_type} | {b.total_flows} | "
            f"{b.total_covertrace_detections} | {b.rule_hits} | {b.false_alarms_at_gate} |"
        )

    lines.extend(
        [
            "",
            "## 3. Different-Domain Tunnel Limit",
            "",
            f"- {DIFFERENT_DOMAIN_LIMIT_NOTE}",
            "",
            "| Dataset | Type | Domain | Flows | Rule Hits | CoverTrace Detections | "
            "Max Score | Caught (>=0.70) |",
            "|---|---|---|---:|---:|---:|---:|---|",
        ]
    )
    for lim in limit_rows:
        caught = "yes" if lim.caught_at_gate else "no"
        lines.append(
            f"| {lim.dataset_name} | {lim.dataset_type} | {lim.domain} | {lim.total_flows} | "
            f"{lim.rule_hits} | {lim.total_covertrace_detections} | {lim.max_score:.4f} | {caught} |"
        )
    lines.append("")
    path.write_bytes("\n".join(lines).encode("utf-8"))


def run_closed_loop_eval(
    demo_pcap: Path | None = None,
    crafted_dirs: list[Path] | None = None,
    real_dirs: list[Path] | None = None,
    other_domain_pcap: Path | None = None,
    output_dir: Path = Path("eval/results"),
    seed: int = 42,
    window_seconds: float = 60.0,
) -> dict:
    """Run scripted session, approve Rules, measure before/after, benign, and different-domain."""
    output_dir.mkdir(parents=True, exist_ok=True)
    session, approved_rules = run_scripted_session(seed=seed)

    resolved_demo = demo_pcap or Path("data/demo/dns_tunnel_plus_benign.pcap")
    demo_flows = list(ReplaySource(resolved_demo).flows())
    demo_entity = _tunnel_entity_from_pcap(resolved_demo)

    # Multi-flow stream on the exact scripted domain t.example.test (25 flows, 1 query/flow)
    # so before vs after captures flow-count (20 -> 1) and elapsed-second speedup directly.
    mf_flows = build_multiflow_tunnel_flows(
        domain="t.example.test",
        src_ip="10.88.2.20",
        n_flows=25,
        seed=seed,
    )
    mf_entity = ("10.88.2.20", "10.0.0.53")

    before_after = [
        _measure_tunnel_flows(
            resolved_demo.as_posix(),
            "crafted_pcap",
            "without_rule",
            demo_flows,
            demo_entity,
            rules=[],
            seed=seed,
            window_seconds=window_seconds,
        ),
        _measure_tunnel_flows(
            resolved_demo.as_posix(),
            "crafted_pcap",
            "with_approved_rule",
            demo_flows,
            demo_entity,
            rules=approved_rules,
            seed=seed,
            window_seconds=window_seconds,
        ),
        _measure_tunnel_flows(
            "seeded_multiflow_t_example_test",
            "crafted_multiflow",
            "without_rule",
            mf_flows,
            mf_entity,
            rules=[],
            seed=seed,
            window_seconds=window_seconds,
        ),
        _measure_tunnel_flows(
            "seeded_multiflow_t_example_test",
            "crafted_multiflow",
            "with_approved_rule",
            mf_flows,
            mf_entity,
            rules=approved_rules,
            seed=seed,
            window_seconds=window_seconds,
        ),
    ]

    benign_rows = [
        _evaluate_benign_pcap(
            dtype, pcap, rules=approved_rules, seed=seed, window_seconds=window_seconds
        )
        for dtype, pcap in _benign_pcaps(crafted_dirs, real_dirs)
    ]

    # Different-domain limit checks: committed real tool pcap (lab.test) + short seeded domain
    limit_rows: list[LimitCheckRow] = []
    candidate_other = other_domain_pcap or Path("data/test/tunnel_dns_tool.pcap")
    if candidate_other.is_file():
        other_flows = list(ReplaySource(candidate_other).flows())
        other_entity = _tunnel_entity_from_pcap(candidate_other)
        other_domain = (
            ".".join(other_flows[0].dns_queries[0].qname.strip(".").split(".")[-2:])
            if other_flows and other_flows[0].dns_queries
            else "unknown"
        )
        limit_rows.append(
            _evaluate_different_domain(
                candidate_other.as_posix(),
                "real",
                other_domain,
                other_flows,
                other_entity,
                rules=approved_rules,
                seed=seed,
                window_seconds=window_seconds,
            )
        )

    short_other_flows = build_multiflow_tunnel_flows(
        domain="alt-c2.example.test",
        src_ip="10.91.2.99",
        n_flows=10,
        seed=seed + 100,
    )
    limit_rows.append(
        _evaluate_different_domain(
            "seeded_different_domain_tunnel",
            "crafted_multiflow",
            "alt-c2.example.test",
            short_other_flows,
            ("10.91.2.99", "10.0.0.53"),
            rules=approved_rules,
            seed=seed,
            window_seconds=window_seconds,
        )
    )

    _write_before_after_csv(output_dir / "closed_loop_before_after.csv", seed, before_after)
    _write_benign_csv(output_dir / "closed_loop_benign_check.csv", seed, benign_rows)
    _write_limit_csv(output_dir / "closed_loop_different_domain_limit.csv", seed, limit_rows)
    summary_path = output_dir / "closed_loop_summary.md"
    _write_summary_md(
        summary_path, seed, session, approved_rules, before_after, benign_rows, limit_rows
    )

    return {
        "seed": seed,
        "session": session,
        "rules": approved_rules,
        "before_after": before_after,
        "benign_rows": benign_rows,
        "limit_rows": limit_rows,
        "summary_path": summary_path,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="eval.closed_loop_eval",
        description="Measure the MimicNet -> CoverTrace closed loop before and after a Rule (#90).",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--window", type=float, default=60.0)
    parser.add_argument("--output-dir", type=Path, default=Path("eval/results"))
    parser.add_argument("--demo-pcap", type=Path, default=None)
    parser.add_argument("--other-domain-pcap", type=Path, default=None)
    parser.add_argument("--crafted-dir", type=Path, action="append", default=None)
    parser.add_argument("--real-dir", type=Path, action="append", default=None)
    args = parser.parse_args(argv)

    res = run_closed_loop_eval(
        demo_pcap=args.demo_pcap,
        crafted_dirs=args.crafted_dir,
        real_dirs=args.real_dir,
        other_domain_pcap=args.other_domain_pcap,
        output_dir=args.output_dir,
        seed=args.seed,
        window_seconds=args.window,
    )
    print(f"Closed-loop evaluation complete (seed={res['seed']}).")
    print(f"Summary: {res['summary_path'].as_posix()}")
    print(ATTACKER_SCRIPT_NOTE)
    print(RULE_SCORE_NOTE)
    return 0


if __name__ == "__main__":
    sys.exit(main())
