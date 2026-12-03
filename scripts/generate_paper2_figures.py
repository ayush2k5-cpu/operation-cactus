"""Generate publication PNG figures for Paper 2 strictly from measured JSON (#172).

Reads all values dynamically from `eval/results/mimicnet_benchmark.json` with zero
hard-coded latency, flow-count, or speedup constants.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


def _apply_style() -> None:
    plt.rcParams["font.family"] = "serif"
    plt.rcParams["font.serif"] = ["DejaVu Serif", "Times New Roman", "serif"]
    plt.rcParams["font.size"] = 9.5
    plt.rcParams["axes.titlesize"] = 11.0
    plt.rcParams["axes.labelsize"] = 10.0


def _plot_inprocess_latency(data: dict, out_path: Path) -> None:
    lat = data["in_process_latency_ms"]
    runs = int(data["metadata"]["runs"])
    stages = [
        ("play()\nSshLikeShell", lat["play_ssh_like_shell"]),
        ("tag_events()\nMITRE", lat["tag_events"]),
        ("rules_from()\nIoC Rules", lat["rules_from"]),
        ("EngageBusy\nLock Check", lat["engage_busy_refusal"]),
        ("Combined\nIn-Process", lat["combined_pipeline"]),
    ]
    labels = [name for name, _ in stages]
    means = [item["mean_ms"] for _, item in stages]
    stdevs = [item["stdev_ms"] for _, item in stages]
    medians = [item["median_ms"] for _, item in stages]
    p95s = [item["p95_ms"] for _, item in stages]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.1), dpi=300)
    colors = ["#1f4e79", "#2e75b6", "#5b9bd5", "#7f8c8d", "#0d233a"]
    bars = ax1.bar(
        labels, means, yerr=stdevs, capsize=3.5, color=colors, edgecolor="black", linewidth=0.8
    )
    ax1.set_ylabel("Latency (ms)")
    ax1.set_title(f"(a) In-Process Stage Mean Latency (N={runs})")
    ax1.grid(axis="y", linestyle="--", alpha=0.45)
    top = max((m + s for m, s in zip(means, stdevs, strict=True)), default=0.1) * 1.28
    ax1.set_ylim(0, max(top, 0.05))
    for bar, mean in zip(bars, means, strict=True):
        ax1.text(
            bar.get_x() + bar.get_width() / 2.0,
            mean + top * 0.03,
            f"{mean:.4f}",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
        )

    x = np.arange(len(labels))
    w = 0.36
    b1 = ax2.bar(x - w / 2, medians, w, label="Median (p50)", color="#5b9bd5", edgecolor="black")
    b2 = ax2.bar(x + w / 2, p95s, w, label="p95", color="#1f4e79", edgecolor="black")
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels)
    ax2.set_ylabel("Latency (ms)")
    ax2.set_title("(b) In-Process Tail Profile (Median vs p95)")
    ax2.grid(axis="y", linestyle="--", alpha=0.45)
    top2 = max(p95s or [0.1]) * 1.25
    ax2.set_ylim(0, max(top2, 0.05))
    ax2.legend(loc="upper left")
    for bar in list(b1) + list(b2):
        h = bar.get_height()
        ax2.text(
            bar.get_x() + bar.get_width() / 2.0,
            h + top2 * 0.02,
            f"{h:.4f}",
            ha="center",
            va="bottom",
            fontsize=7.5,
        )

    fig.tight_layout()
    fig.savefig(out_path, dpi=300)
    plt.close(fig)


def _plot_closed_loop(data: dict, out_path: Path) -> None:
    rows = data["closed_loop"]["before_after"]
    by_key = {(r["dataset_type"], r["condition"]): r for r in rows}

    mf_before = by_key[("crafted_multiflow", "without_rule")]
    mf_after = by_key[("crafted_multiflow", "with_approved_rule")]
    pcap_before = by_key[("crafted_pcap", "without_rule")]
    pcap_after = by_key[("crafted_pcap", "with_approved_rule")]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.1), dpi=300)

    # Panel (a): Multi-flow acceleration (flows and seconds to first Detection)
    x = np.arange(2)
    w = 0.35
    flows_vals = [
        mf_before["tunnel_flows_to_first_detection"] or 0,
        mf_after["tunnel_flows_to_first_detection"] or 0,
    ]
    sec_vals = [
        mf_before["seconds_from_tunnel_start"] or 0.0,
        mf_after["seconds_from_tunnel_start"] or 0.0,
    ]
    bf = ax1.bar(
        x - w / 2,
        flows_vals,
        w,
        label="Tunnel Flows to 1st Det",
        color="#c0392b",
        edgecolor="black",
    )
    bs = ax1.bar(
        x + w / 2,
        sec_vals,
        w,
        label="Seconds from Tunnel Start",
        color="#2980b9",
        edgecolor="black",
    )
    ax1.set_xticks(x)
    ax1.set_xticklabels(["Without Rule", "With Approved Rule"])
    ax1.set_title("(a) Ephemeral-Port Multi-Flow Acceleration")
    ax1.grid(axis="y", linestyle="--", alpha=0.45)
    top_a = max(flows_vals + sec_vals + [1]) * 1.25
    ax1.set_ylim(0, top_a)
    ax1.legend(loc="upper right")
    for bar in bf:
        h = bar.get_height()
        ax1.text(
            bar.get_x() + bar.get_width() / 2.0,
            h + top_a * 0.02,
            f"{int(h)}",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
        )
    for bar in bs:
        h = bar.get_height()
        ax1.text(
            bar.get_x() + bar.get_width() / 2.0,
            h + top_a * 0.02,
            f"{h:.2f}s",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
        )

    # Panel (b): Detection scores before vs after approved Rule
    x2 = np.arange(2)
    scores_before = [pcap_before["score"], mf_before["score"]]
    scores_after = [pcap_after["score"], mf_after["score"]]
    sb = ax2.bar(
        x2 - w / 2, scores_before, w, label="Without Rule", color="#7f8c8d", edgecolor="black"
    )
    sa = ax2.bar(
        x2 + w / 2,
        scores_after,
        w,
        label="With Approved Rule (1.0 by design)",
        color="#1f4e79",
        edgecolor="black",
    )
    ax2.axhline(0.70, color="#c0392b", linestyle="--", linewidth=1.1, label="Gate cutoff (0.70)")
    ax2.set_xticks(x2)
    ax2.set_xticklabels(["Demo Merged Pcap\n(1 flow)", "Seeded Multi-Flow\n(t.example.test)"])
    ax2.set_ylabel("CoverTrace Score")
    ax2.set_ylim(0, 1.20)
    ax2.set_title("(b) Detection Score: Statistical vs Active Rule")
    ax2.grid(axis="y", linestyle="--", alpha=0.45)
    ax2.legend(loc="lower right", fontsize=8.0)
    for bar in list(sb) + list(sa):
        h = bar.get_height()
        ax2.text(
            bar.get_x() + bar.get_width() / 2.0,
            h + 0.025,
            f"{h:.4f}",
            ha="center",
            va="bottom",
            fontsize=8.0,
            fontweight="bold",
        )

    fig.tight_layout()
    fig.savefig(out_path, dpi=300)
    plt.close(fig)


def _plot_mitre_and_limits(data: dict, out_path: Path) -> None:
    facts = data["implementation_facts"]
    benign = data["closed_loop"]["benign_check"]
    limits = data["closed_loop"]["different_domain_limit"]
    before_after = data["closed_loop"]["before_after"]
    target_rule_hits = sum(
        r["rule_hits"] for r in before_after if r["condition"] == "with_approved_rule"
    )
    benign_rule_hits = sum(b["rule_hits"] for b in benign)
    diff_domain_rule_hits = sum(lim["rule_hits"] for lim in limits)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(10.5, 4.1), dpi=300)

    # Panel (a): MITRE coverage & Rule specificity counts
    cat_labels = [
        f"Matched Rules\n(t.example.test)\nN={target_rule_hits}",
        f"Benign Captures\nRule Hits\n(N={len(benign)} pcaps)",
        f"Different-Domain\nRule Hits\n(N={len(limits)} sets)",
        f"MITRE Tags\n(Scripted={len(facts['scripted_mitre_tags'])}/{facts['mitre_table_rows']},\nBenign={facts['unknown_command_tags_count']})",
    ]
    cat_vals = [
        target_rule_hits,
        benign_rule_hits,
        diff_domain_rule_hits,
        len(facts["scripted_mitre_tags"]),
    ]
    bar_colors = ["#1f4e79", "#27ae60", "#c0392b", "#2e75b6"]
    b = ax1.bar(cat_labels, cat_vals, color=bar_colors, edgecolor="black", linewidth=0.8)
    ax1.set_ylabel("Count")
    ax1.set_title("(a) Rule Specificity & MITRE Table Coverage")
    ax1.grid(axis="y", linestyle="--", alpha=0.45)
    top_c = max(cat_vals + [1]) * 1.25
    ax1.set_ylim(0, top_c)
    for bar in b:
        h = bar.get_height()
        ax1.text(
            bar.get_x() + bar.get_width() / 2.0,
            h + top_c * 0.025,
            f"{int(h)}",
            ha="center",
            va="bottom",
            fontsize=9.0,
            fontweight="bold",
        )

    # Panel (b): Different-domain limit vs Target domain score
    target_score = max(r["score"] for r in before_after if r["condition"] == "with_approved_rule")
    domain_names = ["t.example.test\n(Matched Rule)"] + [
        f"{lim['domain']}\n(Diff Domain)" for lim in limits
    ]
    domain_scores = [target_score] + [lim["max_score"] for lim in limits]
    d_colors = ["#1f4e79"] + ["#e67e22" if s > 0 else "#95a5a6" for s in domain_scores[1:]]
    bd = ax2.bar(domain_names, domain_scores, color=d_colors, edgecolor="black", linewidth=0.8)
    ax2.axhline(0.70, color="#c0392b", linestyle="--", linewidth=1.1, label="Gate cutoff (0.70)")
    ax2.set_ylabel("Max CoverTrace Score")
    ax2.set_ylim(0, 1.18)
    ax2.set_title("(b) Domain Specificity Limit Across Tunnels")
    ax2.grid(axis="y", linestyle="--", alpha=0.45)
    ax2.legend(loc="upper right", fontsize=8.5)
    for bar in bd:
        h = bar.get_height()
        ax2.text(
            bar.get_x() + bar.get_width() / 2.0,
            h + 0.025,
            f"{h:.4f}",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
        )

    fig.tight_layout()
    fig.savefig(out_path, dpi=300)
    plt.close(fig)


def generate_figures(
    benchmark_json: Path = Path("eval/results/mimicnet_benchmark.json"),
    output_dir: Path = Path("eval/results"),
) -> list[Path]:
    """Read measured JSON and generate all 3 Paper 2 figures."""
    data = json.loads(benchmark_json.read_text(encoding="utf-8"))
    output_dir.mkdir(parents=True, exist_ok=True)
    _apply_style()

    fig1 = output_dir / "paper2_fig1_inprocess_latency.png"
    fig2 = output_dir / "paper2_fig2_closed_loop_before_after.png"
    fig3 = output_dir / "paper2_fig3_mitre_and_limits.png"

    _plot_inprocess_latency(data, fig1)
    _plot_closed_loop(data, fig2)
    _plot_mitre_and_limits(data, fig3)
    return [fig1, fig2, fig3]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate Paper 2 PNG figures from benchmark JSON."
    )
    parser.add_argument(
        "--benchmark-json", type=Path, default=Path("eval/results/mimicnet_benchmark.json")
    )
    parser.add_argument("--output-dir", type=Path, default=Path("eval/results"))
    args = parser.parse_args(argv)
    paths = generate_figures(benchmark_json=args.benchmark_json, output_dir=args.output_dir)
    for p in paths:
        print(f"Generated: {p.as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
