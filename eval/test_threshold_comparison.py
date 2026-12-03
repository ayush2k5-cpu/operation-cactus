"""Tests for fixed 3.5-bit vs learned Baseline comparison (ticket #89)."""

from __future__ import annotations

import csv
import random
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from eval.threshold_comparison import (
    DEMO_STEP7_NOTE,
    REAL_EXCLUSIONS_NOTE,
    build_mode_config,
    main,
    run_threshold_comparison,
)

T0 = 1_760_000_000.0
ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"


def _dns_pcap(path: Path, specs: list[tuple[str, list[str], list[float]]]) -> Path:
    pkts = []
    for src, labels, gaps in specs:
        t = T0
        for i, lbl in enumerate(labels):
            pkt = (
                Ether()
                / IP(src=src, dst="10.0.0.53")
                / UDP(sport=40000 + i, dport=53)
                / DNS(rd=1, qd=DNSQR(qname=f"{lbl}.t.example.test."))
            )
            pkt.time = t
            pkts.append(pkt)
            t += gaps[i % len(gaps)]
    wrpcap(str(path), sorted(pkts, key=lambda p: p.time))
    return path


def _labels(pcap_path: Path, rows: list[tuple[str, str, str]]) -> None:
    lab = pcap_path.with_suffix(".labels")
    lines = ["src_ip,dst_ip,label", *(f"{s},{d},{lbl}" for s, d, lbl in rows)]
    lab.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _high_entropy_labels(n: int = 30, length: int = 32, seed: int = 42) -> list[str]:
    rng = random.Random(seed)
    return ["".join(rng.choice(ALPHABET) for _ in range(length)) for _ in range(n)]


def _mixed_benign_labels(n: int = 60, seed: int = 11) -> list[str]:
    rng = random.Random(seed)
    words = ["www", "mail", "docs", "api", "static"]
    out: list[str] = []
    for i in range(n):
        if i % 2 == 0:
            out.append(words[(i // 2) % len(words)])
        else:
            out.append("".join(rng.choice(ALPHABET) for _ in range(14)))
    return out


def _build_synthetic_suite(root: Path) -> tuple[Path, Path]:
    crafted = root / "crafted"
    real = root / "real"
    crafted.mkdir(parents=True)
    real.mkdir(parents=True)

    _labels(
        _dns_pcap(crafted / "benign.pcap", [("10.0.1.10", _mixed_benign_labels(60, 1), [1.0])]),
        [("10.0.1.10", "10.0.0.53", "benign")],
    )
    _labels(
        _dns_pcap(
            crafted / "hard_benign_dns.pcap",
            [("10.0.1.11", _high_entropy_labels(30, length=16, seed=2), [1.0])],
        ),
        [("10.0.1.11", "10.0.0.53", "benign")],
    )
    _labels(
        _dns_pcap(
            crafted / "tunnel_dns.pcap",
            [("10.0.2.20", _high_entropy_labels(30, length=44, seed=3), [0.2])],
        ),
        [("10.0.2.20", "10.0.0.53", "tunnel")],
    )

    _labels(
        _dns_pcap(
            real / "benign_dns_generated.pcap", [("10.77.0.3", _mixed_benign_labels(60, 4), [1.0])]
        ),
        [("10.77.0.3", "10.77.0.2", "benign")],
    )
    _labels(
        _dns_pcap(
            real / "tunnel_dns_tool.pcap",
            [("10.77.0.3", _high_entropy_labels(30, length=44, seed=5), [0.2])],
        ),
        [("10.77.0.3", "10.77.0.2", "tunnel")],
    )
    return crafted, real


def test_fixed_mode_pins_min_labels_and_learned_mode_adapts():
    fixed_cfg = build_mode_config("fixed")
    learned_cfg = build_mode_config("learned")
    assert fixed_cfg.baseline_min_labels >= 10**9
    assert fixed_cfg.entropy_threshold == 3.5
    assert learned_cfg.baseline_min_labels < 100


def test_threshold_comparison_separates_datasets_raw_counts_equal_hits_and_demo_guard(
    tmp_path, capsys
):
    crafted_dir, real_dir = _build_synthetic_suite(tmp_path / "data")
    out_dir = tmp_path / "results"

    rc = main(
        [
            "--crafted-dir",
            str(crafted_dir),
            "--real-dir",
            str(real_dir),
            "--output-dir",
            str(out_dir),
            "--seed",
            "42",
        ]
    )
    assert rc == 0
    stdout = capsys.readouterr().out
    assert DEMO_STEP7_NOTE in stdout

    expected_files = (
        "threshold_crafted_comparison.csv",
        "threshold_cdn_stress_comparison.csv",
        "threshold_real_comparison.csv",
        "threshold_equal_hits_crafted.csv",
        "threshold_equal_hits_cdn_stress.csv",
        "threshold_equal_hits_real.csv",
        "threshold_comparison_summary.md",
    )
    for fname in expected_files:
        assert (out_dir / fname).is_file()

    # Crafted table: learned adapts > 3.5 while fixed stays at 3.500, with raw counts present
    with open(out_dir / "threshold_crafted_comparison.csv", encoding="utf-8") as f:
        crafted_rows = list(csv.DictReader(f))
    assert crafted_rows and all(r["dataset_type"] == "crafted" for r in crafted_rows)
    assert all("/" in r["precision_raw"] and "/" in r["recall_raw"] for r in crafted_rows)
    fixed_rows = [r for r in crafted_rows if r["mode"] == "fixed"]
    learned_rows = [r for r in crafted_rows if r["mode"] == "learned"]
    assert all(float(r["baseline_threshold_max"]) == 3.5 for r in fixed_rows)
    assert all(float(r["baseline_threshold_max"]) > 3.5 for r in learned_rows)

    # Real table stays separate and notes CIC-Bell exclusion + Demo Step 7 guard
    with open(out_dir / "threshold_real_comparison.csv", encoding="utf-8") as f:
        real_rows = list(csv.DictReader(f))
    assert real_rows and all(r["dataset_type"] == "real" for r in real_rows)
    assert all(REAL_EXCLUSIONS_NOTE in r["note"] for r in real_rows)
    assert all(DEMO_STEP7_NOTE in r["demo_step7_guard"] for r in real_rows)

    # Seeded CDN-style benign stress: at shipped score_cut = 0.70, equal hits (1) with
    # fewer false alarms under learned (0) than fixed (1)
    with open(out_dir / "threshold_cdn_stress_comparison.csv", encoding="utf-8") as f:
        default_rows = [r for r in csv.DictReader(f) if r["score_cut"] == "0.70"]
    hits_by_mode = {r["mode"]: int(r["hits"]) for r in default_rows}
    fa_by_mode = {r["mode"]: int(r["false_alarms"]) for r in default_rows}
    assert hits_by_mode == {"fixed": 1, "learned": 1}
    assert fa_by_mode["fixed"] == 1
    assert fa_by_mode["learned"] == 0

    with open(out_dir / "threshold_equal_hits_cdn_stress.csv", encoding="utf-8") as f:
        eq_rows = [r for r in csv.DictReader(f) if r["hits"] == "1"]
    assert {r["mode"] for r in eq_rows} == {"fixed", "learned"}


def test_same_seed_gives_byte_identical_threshold_outputs(tmp_path):
    crafted_dir, real_dir = _build_synthetic_suite(tmp_path / "data")
    out1 = tmp_path / "r1"
    out2 = tmp_path / "r2"

    run_threshold_comparison(
        crafted_dirs=[crafted_dir], real_dirs=[real_dir], output_dir=out1, seed=7
    )
    run_threshold_comparison(
        crafted_dirs=[crafted_dir], real_dirs=[real_dir], output_dir=out2, seed=7
    )

    for fname in (
        "threshold_crafted_comparison.csv",
        "threshold_cdn_stress_comparison.csv",
        "threshold_real_comparison.csv",
        "threshold_equal_hits_crafted.csv",
        "threshold_equal_hits_cdn_stress.csv",
        "threshold_equal_hits_real.csv",
        "threshold_comparison_summary.md",
    ):
        assert (out1 / fname).read_bytes() == (out2 / fname).read_bytes()


def test_committed_repo_datasets_run_end_to_end(tmp_path):
    out_dir = tmp_path / "repo_results"
    res = run_threshold_comparison(output_dir=out_dir, seed=42)
    assert set(res["tracks"].keys()) == {"crafted", "cdn_stress", "real"}
    summary = (out_dir / "threshold_comparison_summary.md").read_text(encoding="utf-8")
    assert "Committed Crafted Captures" in summary
    assert "Seeded CDN-Style Benign Stress" in summary
    assert "Committed Real Captures" in summary
    assert DEMO_STEP7_NOTE in summary
