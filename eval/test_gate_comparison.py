"""Tests for Gate vs single-detector comparison (ticket #88)."""

from __future__ import annotations

import csv
import random
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from eval.gate_comparison import (
    CRAFTED_CAVEAT,
    discover_unique_crafted_pcaps,
    main,
    run_comparison,
    split_crafted_tuning_heldout,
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


def _tunnel_labels(n: int = 30, seed: int = 42) -> list[str]:
    rng = random.Random(seed)
    return ["".join(rng.choice(ALPHABET) for _ in range(32)) for _ in range(n)]


def _benign_labels(n: int = 30) -> list[str]:
    return [["www", "mail", "docs", "api"][i % 4] for i in range(n)]


def _build_synthetic_suite(root: Path) -> tuple[Path, Path]:
    crafted = root / "crafted"
    real = root / "real"
    crafted.mkdir(parents=True)
    real.mkdir(parents=True)

    # 2 crafted tunnels + 2 benign (including hard_benign where FlowSight fires alone)
    _labels(
        _dns_pcap(crafted / "tune_tun.pcap", [("10.0.2.20", _tunnel_labels(30, 1), [0.1])]),
        [("10.0.2.20", "10.0.0.53", "tunnel")],
    )
    _labels(
        _dns_pcap(crafted / "held_tun.pcap", [("10.0.2.21", _tunnel_labels(30, 2), [0.1])]),
        [("10.0.2.21", "10.0.0.53", "tunnel")],
    )
    _labels(
        _dns_pcap(
            crafted / "benign.pcap",
            [("10.0.1.10", _benign_labels(30), [2.0, 9.0, 4.5, 15.0, 1.0])],
        ),
        [("10.0.1.10", "10.0.0.53", "benign")],
    )
    _labels(
        _dns_pcap(crafted / "hard_benign.pcap", [("10.0.1.11", _benign_labels(30), [0.1])]),
        [("10.0.1.11", "10.0.0.53", "benign")],
    )

    # 1 real tunnel + 1 real benign
    _labels(
        _dns_pcap(real / "real_tun.pcap", [("10.77.0.3", _tunnel_labels(30, 3), [0.1])]),
        [("10.77.0.3", "10.77.0.2", "tunnel")],
    )
    _labels(
        _dns_pcap(real / "real_ben.pcap", [("10.77.0.3", _benign_labels(30), [0.1])]),
        [("10.77.0.3", "10.77.0.4", "benign")],
    )
    return crafted, real


def test_deduplicates_identical_crafted_pcaps_and_keeps_hard_benign_heldout():
    unique = discover_unique_crafted_pcaps()
    names = [p.name for p in unique]
    assert names.count("hard_benign_dns.pcap") == 1
    tune, held = split_crafted_tuning_heldout(unique, seed=42)
    assert set(tune).isdisjoint(set(held))
    assert any("hard_benign" in p.name for p in held)


def test_gate_comparison_outputs_tables_equal_hits_caveat_and_roc_svgs(tmp_path, capsys):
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
    assert CRAFTED_CAVEAT in stdout

    for fname in (
        "gate_crafted_comparison.csv",
        "gate_real_comparison.csv",
        "gate_equal_hits_crafted.csv",
        "gate_equal_hits_real.csv",
        "gate_comparison_summary.md",
        "roc_covertrace.svg",
        "roc_flowsight.svg",
        "roc_gate.svg",
    ):
        assert (out_dir / fname).is_file()

    # Verify raw counts, chosen threshold, tuning set, and caveat in crafted CSV
    with open(out_dir / "gate_crafted_comparison.csv", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert rows and all(r["dataset_type"] == "crafted" for r in rows)
    assert all(r["chosen_gate_threshold"] and r["tuning_captures"] for r in rows)
    assert all(CRAFTED_CAVEAT in r["note"] for r in rows)
    assert all("/" in r["precision_raw"] and "/" in r["recall_raw"] for r in rows)

    # Verify separate real CSV
    with open(out_dir / "gate_real_comparison.csv", encoding="utf-8") as f:
        real_rows = list(csv.DictReader(f))
    assert real_rows and all(r["dataset_type"] == "real" for r in real_rows)

    # Equal hits on crafted held-out: Gate has fewer false alarms than FlowSight on hard_benign
    with open(out_dir / "gate_equal_hits_crafted.csv", encoding="utf-8") as f:
        eq_rows = [r for r in csv.DictReader(f) if r["hits"] == "1"]
    by_target = {r["target"]: int(r["false_alarms"]) for r in eq_rows}
    assert by_target["gate"] == 0
    assert by_target["flowsight"] == 1

    # Valid SVG ROC plots
    for target in ("covertrace", "flowsight", "gate"):
        svg_text = (out_dir / f"roc_{target}.svg").read_text(encoding="utf-8")
        assert svg_text.startswith("<svg")
        assert "<polyline" in svg_text


def test_same_seed_gives_byte_identical_comparison_outputs(tmp_path):
    crafted_dir, real_dir = _build_synthetic_suite(tmp_path / "data")
    out1 = tmp_path / "r1"
    out2 = tmp_path / "r2"

    run_comparison(crafted_dirs=[crafted_dir], real_dirs=[real_dir], output_dir=out1, seed=7)
    run_comparison(crafted_dirs=[crafted_dir], real_dirs=[real_dir], output_dir=out2, seed=7)

    for fname in (
        "gate_crafted_comparison.csv",
        "gate_real_comparison.csv",
        "gate_equal_hits_crafted.csv",
        "gate_equal_hits_real.csv",
        "gate_comparison_summary.md",
        "roc_covertrace.svg",
        "roc_flowsight.svg",
        "roc_gate.svg",
    ):
        assert (out1 / fname).read_bytes() == (out2 / fname).read_bytes()
