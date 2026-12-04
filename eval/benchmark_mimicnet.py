"""Reproducible empirical benchmark for MimicNet (Paper 2 / ticket #172).

Calls the real shipped MimicNet functions directly (`mimicnet.honeypot.play`,
`mimicnet.honeypot.engage`, `mimicnet.rules.rules_from`, `eval.mitre.tag_events`,
and `eval.closed_loop_eval.run_closed_loop_eval`) with a fixed seed, summarizes latency
distributions, checks banner determinism and `EngageBusy` refusal, and writes a
canonical JSON artifact read by the Paper 2 figure and manuscript generators.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

from contracts.models import Alert, Entity, SessionEvent
from eval.closed_loop_eval import run_closed_loop_eval
from eval.mitre import MITRE_TABLE, tag_events
from mimicnet.honeypot import EngageBusy, Settings, _running, engage, play
from mimicnet.rules import rules_from
from mimicnet.shell import BANNERS, SCRIPTED_ATTACKER, SshLikeShell, pick_banner


def _stats_ms(samples_ms: list[float]) -> dict[str, float]:
    ordered = sorted(samples_ms)
    n = len(ordered)
    p95_idx = min(n - 1, int(0.95 * n))
    return {
        "n": float(n),
        "mean_ms": round(statistics.mean(ordered), 4),
        "stdev_ms": round(statistics.stdev(ordered) if n >= 2 else 0.0, 4),
        "median_ms": round(statistics.median(ordered), 4),
        "p95_ms": round(ordered[p95_idx], 4),
        "min_ms": round(ordered[0], 4),
        "max_ms": round(ordered[-1], 4),
    }


def _docker_available() -> bool:
    try:
        import docker

        client = docker.from_env()
        client.ping()
        return True
    except Exception:
        return False


def _measure_engage_busy(runs: int = 100) -> dict[str, float]:
    """Measure synchronous EngageBusy refusal latency when single-session lock is held."""
    dummy_alert = Alert(
        alert_id="bench-busy-alert",
        entity=Entity(src_ip="10.0.2.20", dst_ip="10.0.0.53"),
        detection_ids=["flowsight-0001", "covertrace-0001"],
        severity="high",
        ts=datetime(2026, 2, 1, tzinfo=UTC),
        status="open",
    )
    latencies: list[float] = []
    if not _running.acquire(blocking=False):
        raise RuntimeError("Honeypot lock already held unexpectedly.")
    try:
        for _ in range(runs):
            t0 = time.perf_counter()
            try:
                engage(dummy_alert, client=object())
            except EngageBusy:
                t1 = time.perf_counter()
                latencies.append((t1 - t0) * 1000.0)
    finally:
        _running.release()
    return _stats_ms(latencies)


def run_benchmark(
    output_json: Path = Path("eval/results/mimicnet_benchmark.json"),
    closed_loop_dir: Path | None = None,
    seed: int = 42,
    runs: int = 500,
) -> dict:
    """Execute reproducible MimicNet benchmarks and write canonical JSON output."""
    if runs < 2:
        raise ValueError("Need at least 2 runs to compute latency statistics.")

    output_json.parent.mkdir(parents=True, exist_ok=True)
    cl_out = closed_loop_dir or output_json.parent
    settings = Settings(banner_seed=seed)

    play_ms: list[float] = []
    tag_ms: list[float] = []
    rule_ms: list[float] = []
    total_ms: list[float] = []
    last_session = None
    last_tags = []
    last_rules = []

    for i in range(runs):
        t0 = time.perf_counter()
        session = play(alert_id=f"bench-{seed}-{i}", settings=settings)
        t1 = time.perf_counter()
        tags = tag_events(session.events)
        t2 = time.perf_counter()
        proposed = rules_from(session)
        t3 = time.perf_counter()

        play_ms.append((t1 - t0) * 1000.0)
        tag_ms.append((t2 - t1) * 1000.0)
        rule_ms.append((t3 - t2) * 1000.0)
        total_ms.append((t3 - t0) * 1000.0)
        last_session = session
        last_tags = tags
        last_rules = proposed

    # Unknown commands yield 0 tags check
    benign_cmds = ["id", "pwd", "ls", "exit"]
    benign_events = [
        SessionEvent(**ev)
        for ev in SshLikeShell(settings.attacker_addr, banner=pick_banner(seed), seed=seed).run(
            benign_cmds
        )
    ]
    benign_tags = tag_events(benign_events)

    # Banner determinism across 10 seeds
    banner_picks = {f"seed_{s}": pick_banner(s) for s in range(seed, seed + 10)}
    unique_banners_observed = len(set(banner_picks.values()))

    # Measure concurrency lock refusal (without starting Docker)
    busy_stats = _measure_engage_busy(runs=min(100, runs))
    docker_live = _docker_available()

    # Reuse #90 directly (zero duplicate closed-loop implementation)
    closed_loop = run_closed_loop_eval(output_dir=cl_out, seed=seed)

    payload = {
        "metadata": {
            "seed": seed,
            "runs": runs,
            "python_version": sys.version.split()[0],
            "platform": sys.platform,
            "docker_daemon_available": docker_live,
            "docker_runtime_measured": False,
            "note": (
                "Container lifecycle latencies omitted because Docker runtime execution "
                "was not benchmarked here; sandbox parameters reflect Settings defaults only."
            ),
        },
        "implementation_facts": {
            "shell_class": "mimicnet.shell.SshLikeShell",
            "banners_count": len(BANNERS),
            "unique_banners_across_10_seeds": unique_banners_observed,
            "scripted_attacker": list(SCRIPTED_ATTACKER),
            "mitre_table_rows": len(MITRE_TABLE),
            "scripted_mitre_tags": [
                {"technique_id": t.technique_id, "name": t.name, "evidence": t.evidence}
                for t in last_tags
            ],
            "unknown_command_tags_count": len(benign_tags),
            "extracted_rules": [
                {"target": r.target, "type": r.type, "match": r.match, "status": r.status}
                for r in last_rules
            ],
            "session_event_count": len(last_session.events) if last_session else 0,
            "container_config": {
                "image": settings.image,
                "memory": settings.memory,
                "cpus": settings.cpus,
                "max_life_s": settings.max_life_s,
                "network_mode": "none",
                "read_only": True,
                "cap_drop": ["ALL"],
            },
        },
        "in_process_latency_ms": {
            "play_ssh_like_shell": _stats_ms(play_ms),
            "tag_events": _stats_ms(tag_ms),
            "rules_from": _stats_ms(rule_ms),
            "combined_pipeline": _stats_ms(total_ms),
            "engage_busy_refusal": busy_stats,
        },
        "closed_loop": {
            "before_after": [
                {
                    "dataset_name": r.dataset_name,
                    "dataset_type": r.dataset_type,
                    "condition": r.condition,
                    "total_flows": r.total_flows,
                    "flows_to_first_detection": r.flows_to_first_detection,
                    "tunnel_flows_to_first_detection": r.tunnel_flows_to_first_detection,
                    "seconds_from_tunnel_start": r.seconds_from_tunnel_start,
                    "score": r.score,
                    "label": r.label,
                    "rule_hits": r.rule_hits,
                }
                for r in closed_loop["before_after"]
            ],
            "benign_check": [
                {
                    "dataset_name": b.dataset_name,
                    "dataset_type": b.dataset_type,
                    "total_flows": b.total_flows,
                    "total_covertrace_detections": b.total_covertrace_detections,
                    "rule_hits": b.rule_hits,
                    "false_alarms_at_gate": b.false_alarms_at_gate,
                }
                for b in closed_loop["benign_rows"]
            ],
            "different_domain_limit": [
                {
                    "dataset_name": lim.dataset_name,
                    "dataset_type": lim.dataset_type,
                    "domain": lim.domain,
                    "total_flows": lim.total_flows,
                    "rule_hits": lim.rule_hits,
                    "total_covertrace_detections": lim.total_covertrace_detections,
                    "max_score": lim.max_score,
                    "caught_at_gate": lim.caught_at_gate,
                }
                for lim in closed_loop["limit_rows"]
            ],
        },
    }

    output_json.write_bytes((json.dumps(payload, indent=2) + "\n").encode("utf-8"))
    return payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="eval.benchmark_mimicnet",
        description="Run measured in-process and closed-loop MimicNet benchmarks (#172).",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--runs", type=int, default=500)
    parser.add_argument(
        "--output-json", type=Path, default=Path("eval/results/mimicnet_benchmark.json")
    )
    args = parser.parse_args(argv)

    data = run_benchmark(output_json=args.output_json, seed=args.seed, runs=args.runs)
    lat = data["in_process_latency_ms"]
    print(f"MimicNet benchmark complete (seed={args.seed}, runs={args.runs}).")
    print(
        f"play(): {lat['play_ssh_like_shell']['mean_ms']:.4f} ms | "
        f"tag_events(): {lat['tag_events']['mean_ms']:.4f} ms | "
        f"rules_from(): {lat['rules_from']['mean_ms']:.4f} ms | "
        f"combined: {lat['combined_pipeline']['mean_ms']:.4f} ms"
    )
    print(f"Saved: {args.output_json.as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
