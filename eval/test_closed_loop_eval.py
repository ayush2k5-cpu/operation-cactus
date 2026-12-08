"""Tests for closed-loop before/after Rule evaluation (ticket #90)."""

from __future__ import annotations

import csv
import random
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from eval.closed_loop_eval import (
    ATTACKER_SCRIPT_NOTE,
    DIFFERENT_DOMAIN_LIMIT_NOTE,
    RULE_SCORE_NOTE,
    main,
    run_closed_loop_eval,
)

T0 = 1_760_000_000.0
ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"


def _dns_pcap(
    path: Path, src: str, labels: list[str], domain: str = "t.example.test", gap: float = 0.5
) -> Path:
    pkts = []
    for i, lbl in enumerate(labels):
        pkt = (
            Ether()
            / IP(src=src, dst="10.0.0.53")
            / UDP(sport=40000, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=f"{lbl}.{domain}."))
        )
        pkt.time = T0 + i * gap
        pkts.append(pkt)
    wrpcap(str(path), pkts)
    return path


def _labels(pcap_path: Path, rows: list[tuple[str, str, str]]) -> None:
    lab = pcap_path.with_suffix(".labels")
    lines = ["src_ip,dst_ip,label", *(f"{s},{d},{lbl}" for s, d, lbl in rows)]
    lab.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _high_entropy_labels(n: int = 30, length: int = 32, seed: int = 42) -> list[str]:
    rng = random.Random(seed)
    return ["".join(rng.choice(ALPHABET) for _ in range(length)) for _ in range(n)]


def _benign_labels(n: int = 30) -> list[str]:
    words = ["www", "mail", "docs", "api"]
    return [words[i % len(words)] for i in range(n)]


def _build_synthetic_suite(root: Path) -> tuple[Path, Path, Path, Path]:
    root.mkdir(parents=True, exist_ok=True)
    demo_pcap = _dns_pcap(
        root / "demo.pcap",
        "10.0.2.20",
        _high_entropy_labels(30, length=40, seed=1),
        domain="t.example.test",
        gap=0.2,
    )
    _labels(demo_pcap, [("10.0.2.20", "10.0.0.53", "tunnel")])

    crafted = root / "crafted"
    real = root / "real"
    crafted.mkdir(parents=True)
    real.mkdir(parents=True)

    _labels(
        _dns_pcap(crafted / "benign.pcap", "10.0.1.10", _benign_labels(30), domain="example.com"),
        [("10.0.1.10", "10.0.0.53", "benign")],
    )
    _labels(
        _dns_pcap(real / "benign_real.pcap", "10.77.0.4", _benign_labels(30), domain="example.org"),
        [("10.77.0.4", "10.0.0.53", "benign")],
    )
    other_domain = _dns_pcap(
        root / "other.pcap",
        "10.77.0.99",
        _high_entropy_labels(10, length=32, seed=9),
        domain="alt.lab.test",
        gap=0.5,
    )
    _labels(other_domain, [("10.77.0.99", "10.0.0.53", "tunnel")])
    return demo_pcap, crafted, real, other_domain


def test_closed_loop_before_after_benign_limit_and_disclosures(tmp_path, capsys):
    demo_pcap, crafted_dir, real_dir, other_pcap = _build_synthetic_suite(tmp_path / "data")
    out_dir = tmp_path / "results"

    rc = main(
        [
            "--demo-pcap",
            str(demo_pcap),
            "--crafted-dir",
            str(crafted_dir),
            "--real-dir",
            str(real_dir),
            "--other-domain-pcap",
            str(other_pcap),
            "--output-dir",
            str(out_dir),
            "--seed",
            "42",
        ]
    )
    assert rc == 0
    stdout = capsys.readouterr().out
    assert ATTACKER_SCRIPT_NOTE in stdout
    assert RULE_SCORE_NOTE in stdout

    for fname in (
        "closed_loop_before_after.csv",
        "closed_loop_benign_check.csv",
        "closed_loop_different_domain_limit.csv",
        "closed_loop_summary.md",
    ):
        assert (out_dir / fname).is_file()

    # Multi-flow before vs after shows strictly fewer flows, fewer seconds, and Rule score 1.0
    with open(out_dir / "closed_loop_before_after.csv", encoding="utf-8") as f:
        ba_rows = list(csv.DictReader(f))
    mf_before = next(
        r
        for r in ba_rows
        if r["dataset_type"] == "crafted_multiflow" and r["condition"] == "without_rule"
    )
    mf_after = next(
        r
        for r in ba_rows
        if r["dataset_type"] == "crafted_multiflow" and r["condition"] == "with_approved_rule"
    )
    assert int(mf_after["tunnel_flows_to_first_detection"]) < int(
        mf_before["tunnel_flows_to_first_detection"]
    )
    assert float(mf_after["seconds_from_tunnel_start"]) < float(
        mf_before["seconds_from_tunnel_start"]
    )
    assert float(mf_after["score"]) == 1.0
    assert mf_after["label"].startswith("rule:")

    # Benign check: zero Rule hits across crafted and real benign captures
    with open(out_dir / "closed_loop_benign_check.csv", encoding="utf-8") as f:
        benign_rows = list(csv.DictReader(f))
    assert benign_rows
    assert all(int(r["rule_hits"]) == 0 for r in benign_rows)

    # Different-domain tunnel: not caught by Rules, zero Rule hits, limit explicitly recorded
    with open(out_dir / "closed_loop_different_domain_limit.csv", encoding="utf-8") as f:
        limit_rows = list(csv.DictReader(f))
    assert limit_rows
    assert all(int(r["rule_hits"]) == 0 for r in limit_rows)
    assert all(r["caught_at_gate"] == "no" for r in limit_rows)
    assert all(DIFFERENT_DOMAIN_LIMIT_NOTE in r["limit_note"] for r in limit_rows)


def test_same_seed_gives_byte_identical_closed_loop_outputs(tmp_path):
    demo_pcap, crafted_dir, real_dir, other_pcap = _build_synthetic_suite(tmp_path / "data")
    out1 = tmp_path / "r1"
    out2 = tmp_path / "r2"

    for out in (out1, out2):
        run_closed_loop_eval(
            demo_pcap=demo_pcap,
            crafted_dirs=[crafted_dir],
            real_dirs=[real_dir],
            other_domain_pcap=other_pcap,
            output_dir=out,
            seed=99,
        )

    for fname in (
        "closed_loop_before_after.csv",
        "closed_loop_benign_check.csv",
        "closed_loop_different_domain_limit.csv",
        "closed_loop_summary.md",
    ):
        assert (out1 / fname).read_bytes() == (out2 / fname).read_bytes()


def test_committed_repo_closed_loop_runs_end_to_end(tmp_path):
    out_dir = tmp_path / "repo_results"
    res = run_closed_loop_eval(output_dir=out_dir, seed=42)
    assert res["session"].mitre
    assert any(r.condition == "with_approved_rule" and r.score == 1.0 for r in res["before_after"])
    assert all(b.rule_hits == 0 for b in res["benign_rows"])
    # the Rule never matches another domain; the real hex tunnel is caught by CoverTrace itself
    assert all(lim.rule_hits == 0 for lim in res["limit_rows"])
    assert {lim.dataset_type: lim.caught_at_gate for lim in res["limit_rows"]} == {
        "real": True,
        "crafted_multiflow": False,
    }
    summary = (out_dir / "closed_loop_summary.md").read_text(encoding="utf-8")
    assert ATTACKER_SCRIPT_NOTE in summary
    assert RULE_SCORE_NOTE in summary
    assert DIFFERENT_DOMAIN_LIMIT_NOTE in summary
