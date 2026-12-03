"""Tests for Paper 1 fused 8-feature logistic regression baseline (ticket #87)."""

from __future__ import annotations

import csv
import random
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from eval.paper1_baseline import (
    FEATURE_NAMES,
    PAPER1_SYNTHETIC_SENTENCE,
    main,
    run_paper1_baseline,
    split_real_captures_by_class,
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
    return ["".join(rng.choice(ALPHABET) for _ in range(36)) for _ in range(n)]


def _benign_labels(n: int = 30) -> list[str]:
    words = ["www", "mail", "docs", "api"]
    return [words[i % len(words)] for i in range(n)]


def _build_synthetic_suite(root: Path) -> tuple[Path, Path]:
    crafted = root / "crafted"
    real = root / "real"
    crafted.mkdir(parents=True)
    real.mkdir(parents=True)

    _labels(
        _dns_pcap(crafted / "tune_tun.pcap", [("10.0.2.20", _tunnel_labels(30, 1), [0.1])]),
        [("10.0.2.20", "10.0.0.53", "tunnel")],
    )
    _labels(
        _dns_pcap(crafted / "held_tun.pcap", [("10.0.2.21", _tunnel_labels(30, 2), [0.1])]),
        [("10.0.2.21", "10.0.0.53", "tunnel")],
    )
    _labels(
        _dns_pcap(crafted / "benign.pcap", [("10.0.1.10", _benign_labels(30), [2.5, 6.0])]),
        [("10.0.1.10", "10.0.0.53", "benign")],
    )
    _labels(
        _dns_pcap(crafted / "hard_benign_dns.pcap", [("10.0.1.11", _benign_labels(30), [0.1])]),
        [("10.0.1.11", "10.0.0.53", "benign")],
    )

    # Multi-capture real set (2 benign + 2 tunnel) so within-real split is exercised
    for idx in (1, 2):
        _labels(
            _dns_pcap(
                real / f"real_tun_{idx}.pcap",
                [(f"10.77.0.{idx}", _tunnel_labels(30, 10 + idx), [0.1])],
            ),
            [(f"10.77.0.{idx}", "10.77.0.53", "tunnel")],
        )
        _labels(
            _dns_pcap(
                real / f"real_ben_{idx}.pcap",
                [(f"10.77.1.{idx}", _benign_labels(30), [3.0, 5.5])],
            ),
            [(f"10.77.1.{idx}", "10.77.0.53", "benign")],
        )
    return crafted, real


def test_real_capture_split_shares_no_capture(tmp_path):
    _, real_dir = _build_synthetic_suite(tmp_path / "data")
    real_pcaps = sorted(real_dir.glob("*.pcap"))
    split = split_real_captures_by_class(real_pcaps, seed=42)
    assert split is not None
    train_caps, test_caps = split
    assert train_caps and test_caps
    assert set(train_caps).isdisjoint(set(test_caps))


def test_paper1_baseline_outputs_separate_real_file_sentence_and_disjoint_splits(tmp_path, capsys):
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
    assert PAPER1_SYNTHETIC_SENTENCE in stdout

    for fname in (
        "paper1_baseline_crafted.csv",
        "paper1_baseline_real.csv",
        "paper1_synthetic_sentence.txt",
        "paper1_baseline_summary.md",
    ):
        assert (out_dir / fname).is_file()

    # Exact Paper 1 synthetic sentence saved beside outputs
    sentence = (out_dir / "paper1_synthetic_sentence.txt").read_text(encoding="utf-8")
    assert "96.0%" in sentence
    assert "0.970" in sentence
    assert "synthetic, from the paper" in sentence.lower()

    # Crafted & real CSVs stay separate, raw counts present, zero train/test overlap,
    # and Paper 1's own synthetic numbers never appear inside metric CSV rows
    for csv_name, expected_type in (
        ("paper1_baseline_crafted.csv", "crafted"),
        ("paper1_baseline_real.csv", "real"),
    ):
        raw_text = (out_dir / csv_name).read_text(encoding="utf-8")
        assert "96.0" not in raw_text and "0.970" not in raw_text
        with open(out_dir / csv_name, encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        assert rows and all(r["dataset_type"] == expected_type for r in rows)
        assert all(r["train_test_overlap"] == "no" for r in rows)
        assert all("/" in r["precision_raw"] and "/" in r["recall_raw"] for r in rows)
        train_set = set(rows[0]["train_captures"].split(";"))
        eval_set = set(rows[0]["evaluated_captures"].split(";"))
        assert train_set.isdisjoint(eval_set)

    # Summary Markdown keeps Paper 1 synthetic numbers out of every table row
    md_lines = (out_dir / "paper1_baseline_summary.md").read_text(encoding="utf-8").splitlines()
    table_lines = [line for line in md_lines if line.startswith("|")]
    assert table_lines
    assert all("96.0%" not in line and "0.970" not in line for line in table_lines)


def test_same_seed_gives_byte_identical_paper1_outputs(tmp_path):
    crafted_dir, real_dir = _build_synthetic_suite(tmp_path / "data")
    out1 = tmp_path / "r1"
    out2 = tmp_path / "r2"

    for out in (out1, out2):
        run_paper1_baseline(
            crafted_dirs=[crafted_dir], real_dirs=[real_dir], output_dir=out, seed=17
        )

    for fname in (
        "paper1_baseline_crafted.csv",
        "paper1_baseline_real.csv",
        "paper1_synthetic_sentence.txt",
        "paper1_baseline_summary.md",
    ):
        assert (out1 / fname).read_bytes() == (out2 / fname).read_bytes()


def test_committed_repo_paper1_baseline_runs_end_to_end(tmp_path):
    assert len(FEATURE_NAMES) == 8
    out_dir = tmp_path / "repo_results"
    res = run_paper1_baseline(output_dir=out_dir, seed=42)
    assert set(res["train_captures"]).isdisjoint(set(res["heldout_captures"]))
    assert set(res["real_train_captures"]).isdisjoint(set(res["real_test_captures"]))
    assert len(res["crafted_rows"]) == 2
    assert len(res["real_rows"]) == 2
