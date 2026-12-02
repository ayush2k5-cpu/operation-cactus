"""Tests for ticket #48: ICMP timing chi-square and adaptive baseline.

Every test uses the CoverTrace entry point fed by flows from ReplaySource
on pcaps built by scapy inside the test.
"""

import random
import string
from pathlib import Path

import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from capture.replay import ReplaySource
from covertrace.detector import CoverTrace, CoverTraceConfig, load_config

T0 = 1_760_000_000.0


def make_icmp_pcap(path, src, dst, gaps):
    """Build a pcap with ICMP echo requests at the given inter-arrival gaps (seconds)."""
    pkts = []
    t = T0
    for i, gap in enumerate([-1] + list(gaps)):
        if i > 0:
            t += gap
        pkt = Ether() / IP(src=src, dst=dst) / ICMP(type=8, seq=i)
        pkt.time = t
        pkts.append(pkt)
    wrpcap(str(path), pkts)
    return path


def make_dns_pcap(path, src, qnames, gap=0.5, dst="10.0.0.53"):
    """Build a pcap with one DNS query per packet."""
    pkts = []
    for i, qname in enumerate(qnames):
        pkt = (
            Ether()
            / IP(src=src, dst=dst)
            / UDP(sport=40000 + i, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=qname))
        )
        pkt.time = T0 + i * gap
        pkts.append(pkt)
    wrpcap(str(path), pkts)
    return path


# --- ICMP timing chi-square tests ---


def test_regular_ping_pattern_fires(tmp_path):
    """Perfectly regular pings (all gaps identical) trigger the ICMP checker."""
    gaps = [0.1] * 24
    pcap = make_icmp_pcap(tmp_path / "reg.pcap", "10.0.0.5", "10.0.0.1", gaps)
    ct = CoverTrace(CoverTraceConfig(entropy_threshold=99.0))
    found = [d for f in ReplaySource(pcap).flows() if (d := ct.analyze(f))]
    assert len(found) == 1
    assert found[0].label == "icmp-timing"
    assert found[0].features["chi_square"] > 30.0


@pytest.mark.parametrize("jitter", [0.0, 0.005])
def test_two_level_ping_pattern_fires(tmp_path: Path, jitter: float) -> None:
    """Alternating short and long gaps trigger the ICMP checker."""
    rng = random.Random(0)
    gaps = [gap + rng.gauss(0.0, jitter) for gap in [0.1, 0.5] * 12]
    pcap = make_icmp_pcap(tmp_path / "two.pcap", "10.0.0.5", "10.0.0.1", gaps)
    ct = CoverTrace(CoverTraceConfig(entropy_threshold=99.0))
    found = [d for f in ReplaySource(pcap).flows() if (d := ct.analyze(f))]
    assert len(found) == 1
    assert found[0].label == "icmp-timing"


@pytest.mark.parametrize("distribution", ["exponential", "gaussian"])
@pytest.mark.parametrize("seed", range(100))
def test_ordinary_jittery_pings_quiet(tmp_path: Path, distribution: str, seed: int) -> None:
    rng = random.Random(seed)
    if distribution == "exponential":
        gaps = [1.0 + rng.expovariate(1 / 0.02) for _ in range(39)]
    else:
        gaps = [rng.gauss(1.0, 0.002) for _ in range(39)]
    pcap = make_icmp_pcap(tmp_path / "jitter.pcap", "10.0.0.5", "10.0.0.1", gaps)
    (flow,) = ReplaySource(pcap).flows()
    assert CoverTrace().analyze(flow) is None


def test_jittery_pings_with_loss_quiet(tmp_path: Path) -> None:
    rng = random.Random(0)
    gaps = [1.0 + rng.expovariate(1 / 0.02) for _ in range(39)]
    gaps[10] = gaps[30] = 2.0
    pcap = make_icmp_pcap(tmp_path / "lost.pcap", "10.0.0.5", "10.0.0.1", gaps)
    (flow,) = ReplaySource(pcap).flows()
    assert CoverTrace().analyze(flow) is None


def test_normal_uneven_pings_quiet(tmp_path):
    """Pings with high natural variance do not trigger the ICMP checker."""
    rng = random.Random(99)
    gaps = [rng.uniform(0.05, 2.0) for _ in range(24)]
    pcap = make_icmp_pcap(tmp_path / "uneven.pcap", "10.0.0.5", "10.0.0.1", gaps)
    ct = CoverTrace(CoverTraceConfig(entropy_threshold=99.0))
    found = [d for f in ReplaySource(pcap).flows() if (d := ct.analyze(f))]
    assert found == []


def test_icmp_needs_min_pings(tmp_path):
    """Fewer than 20 pings should not trigger even with a regular pattern."""
    gaps = [0.1] * 18
    pcap = make_icmp_pcap(tmp_path / "few.pcap", "10.0.0.5", "10.0.0.1", gaps)
    ct = CoverTrace(CoverTraceConfig(entropy_threshold=99.0))
    found = [d for f in ReplaySource(pcap).flows() if (d := ct.analyze(f))]
    assert found == []


def test_bidirectional_pings_deduped(tmp_path):
    """Normal bidirectional pings (request + reply within 2ms) should not fire.

    ReplaySource groups both directions into one flow, so icmp_ts contains
    both echo request and echo reply timestamps. Without dedup this creates a
    two-level timing pattern that falsely triggers.
    """
    pkts = []
    t = T0
    for i in range(25):
        req = Ether() / IP(src="10.0.0.5", dst="10.0.0.1") / ICMP(type=8, seq=i)
        req.time = t
        pkts.append(req)
        reply = Ether() / IP(src="10.0.0.1", dst="10.0.0.5") / ICMP(type=0, seq=i)
        reply.time = t + 0.002
        pkts.append(reply)
        t += 1.0 + random.Random(50 + i).uniform(-0.05, 0.05)

    pcap = tmp_path / "bidir.pcap"
    wrpcap(str(pcap), pkts)

    ct = CoverTrace(CoverTraceConfig(entropy_threshold=99.0))
    found = [d for f in ReplaySource(pcap).flows() if (d := ct.analyze(f))]
    assert found == [], "Bidirectional normal pings should not trigger after dedup"


def test_icmp_episode_suppresses_and_resets(tmp_path):
    """After ICMP flag, more pings are suppressed; after quiet window, re-flags."""
    pkts = []
    t = T0
    for i in range(25):
        pkt = Ether() / IP(src="10.0.0.5", dst="10.0.0.1") / ICMP(type=8, seq=i)
        pkt.time = t
        pkts.append(pkt)
        t += 0.1

    t += 65.0

    for i in range(25):
        pkt = Ether() / IP(src="10.0.0.5", dst="10.0.0.1") / ICMP(type=8, seq=100 + i)
        pkt.time = t
        pkts.append(pkt)
        t += 0.1

    pcap = tmp_path / "icmp_ep.pcap"
    wrpcap(str(pcap), pkts)

    ct = CoverTrace(CoverTraceConfig(entropy_threshold=99.0))
    found = [d for f in ReplaySource(pcap).flows() if (d := ct.analyze(f))]
    assert len(found) == 2, f"Expected 2 (flag, quiet, re-flag), got {len(found)}"


# --- Adaptive baseline tests ---


def _low_entropy_names(n, seed=1):
    """Generate DNS names with low subdomain entropy (~1.0-2.0 bits)."""
    rng = random.Random(seed)
    words = ["www", "mail", "ns1", "ftp", "api", "cdn", "mx", "pop", "smtp", "dns"]
    return [rng.choice(words) + ".example.test." for _ in range(n)]


def _high_entropy_names(n, seed=2):
    """Generate DNS names with high subdomain entropy (~3.5-3.9 bits)."""
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        label = "".join(rng.choice(string.ascii_lowercase[:15]) for _ in range(15))
        out.append(label + ".example.test.")
    return out


def _borderline_names(n, seed=3):
    """Generate DNS names at entropy ~3.32 bits (permutations of 10 letters)."""
    rng = random.Random(seed)
    alphabet = list("abcdefghij")
    out = []
    for _ in range(n):
        perm = alphabet[:]
        rng.shuffle(perm)
        out.append("".join(perm) + ".example.test.")
    return out


def test_two_normals_different_outcomes(tmp_path):
    """Same borderline query fires under a low-entropy baseline (threshold=3.0)
    but stays quiet under a high-entropy baseline (threshold~3.7).

    Uses min_queries=1 so the first borderline query triggers evaluation before
    it can shift the adaptive threshold significantly.
    """
    training_low = _low_entropy_names(60, seed=10)
    training_high = _high_entropy_names(60, seed=11)
    test_names = _borderline_names(5, seed=12)

    pcap_train_low = make_dns_pcap(tmp_path / "train_low.pcap", "10.0.0.1", training_low, gap=0.5)
    pcap_train_high = make_dns_pcap(
        tmp_path / "train_high.pcap", "10.0.0.2", training_high, gap=0.5
    )
    pcap_test = make_dns_pcap(tmp_path / "test.pcap", "10.0.0.5", test_names, gap=0.5)

    cfg_low = CoverTraceConfig(baseline_min_labels=50, min_queries=1)
    ct_low = CoverTrace(cfg_low)
    for f in ReplaySource(pcap_train_low).flows():
        ct_low.analyze(f)
    low_threshold = ct_low._baseline.threshold
    assert low_threshold <= 3.1, f"Low baseline threshold too high: {low_threshold}"

    cfg_high = CoverTraceConfig(baseline_min_labels=50, min_queries=1)
    ct_high = CoverTrace(cfg_high)
    for f in ReplaySource(pcap_train_high).flows():
        ct_high.analyze(f)
    high_threshold = ct_high._baseline.threshold
    assert high_threshold > 3.3, f"High baseline threshold too low: {high_threshold}"

    found_low = [d for f in ReplaySource(pcap_test).flows() if (d := ct_low.analyze(f))]
    found_high = [d for f in ReplaySource(pcap_test).flows() if (d := ct_high.analyze(f))]

    assert len(found_low) == 1, f"Low baseline should fire, threshold={low_threshold}"
    assert found_high == [], f"High baseline should stay quiet, threshold={high_threshold}"


def test_flagged_entity_does_not_move_baseline(tmp_path):
    """After an Entity is flagged, its subsequent traffic must not shift the baseline.

    Pre-flagging traffic does feed the baseline (correct per spec). This test
    checks that AFTER the entity is flagged, additional tunnel traffic from that
    same entity is excluded from the baseline.
    """
    normal = _low_entropy_names(60, seed=20)
    rng1 = random.Random(21)
    tunnel_batch1 = [
        "".join(rng1.choice("abcdefghijklmnop") for _ in range(16)) + ".t.evil.test."
        for _ in range(5)
    ]
    rng2 = random.Random(22)
    tunnel_batch2 = [
        "".join(rng2.choice("abcdefghijklmnop") for _ in range(16)) + ".t.evil.test."
        for _ in range(25)
    ]

    pcap_normal = make_dns_pcap(tmp_path / "normal.pcap", "10.0.0.1", normal, gap=0.5)
    pcap_batch1 = make_dns_pcap(tmp_path / "batch1.pcap", "10.0.0.5", tunnel_batch1, gap=0.3)
    pcap_batch2 = make_dns_pcap(tmp_path / "batch2.pcap", "10.0.0.5", tunnel_batch2, gap=0.3)

    ct = CoverTrace(CoverTraceConfig(baseline_min_labels=50, min_queries=1))

    for f in ReplaySource(pcap_normal).flows():
        ct.analyze(f)

    detections = []
    for f in ReplaySource(pcap_batch1).flows():
        d = ct.analyze(f)
        if d:
            detections.append(d)
    assert len(detections) == 1, "Tunnel batch 1 should flag the entity"

    threshold_after_flag = ct._baseline.threshold

    for f in ReplaySource(pcap_batch2).flows():
        ct.analyze(f)

    threshold_after_more = ct._baseline.threshold
    assert threshold_after_flag == threshold_after_more, (
        f"Baseline shifted after already-flagged traffic: "
        f"{threshold_after_flag} -> {threshold_after_more}"
    )


def test_first_50_labels_use_static_limit(tmp_path):
    """Before 50 labels are seen, the static threshold (3.5) applies."""
    names = _low_entropy_names(40, seed=30)
    pcap = make_dns_pcap(tmp_path / "early.pcap", "10.0.0.1", names, gap=0.5)

    ct = CoverTrace(CoverTraceConfig(baseline_min_labels=50))
    for f in ReplaySource(pcap).flows():
        ct.analyze(f)

    assert ct._baseline.total_count < 50
    assert ct._baseline.threshold == 3.5


def test_threshold_never_below_floor(tmp_path):
    """Even with very low entropy traffic, the threshold stays at the floor."""
    names = ["aaa.example.test."] * 60
    pcap = make_dns_pcap(tmp_path / "floor.pcap", "10.0.0.1", names, gap=0.5)

    ct = CoverTrace(CoverTraceConfig(baseline_min_labels=50))
    for f in ReplaySource(pcap).flows():
        ct.analyze(f)

    assert ct._baseline.total_count >= 50
    assert ct._baseline.threshold == 3.0, (
        f"Threshold should be floor 3.0, got {ct._baseline.threshold}"
    )


# --- Settings tests ---


@pytest.mark.parametrize(
    ("gaps", "setting", "value"),
    [
        ([0.9998, 1.0002] * 12, "icmp_exact_cv", 0.0001),
        ([0.1, 0.5] * 12, "icmp_min_cv", 0.8),
    ],
)
def test_icmp_cv_settings_change_behaviour(
    tmp_path: Path, gaps: list[float], setting: str, value: float
) -> None:
    pcap = make_icmp_pcap(tmp_path / "cv.pcap", "10.0.0.5", "10.0.0.1", gaps)
    (flow,) = ReplaySource(pcap).flows()
    assert CoverTrace().analyze(flow) is not None

    config_path = tmp_path / "settings.toml"
    config_path.write_text(f"{setting} = {value}\n", encoding="utf-8")
    assert CoverTrace(load_config(config_path)).analyze(flow) is None


def test_icmp_settings_change_behaviour(tmp_path):
    """Lowering the chi-square threshold catches weaker patterns."""
    rng = random.Random(40)
    gaps = [rng.uniform(0.08, 0.15) for _ in range(24)]
    pcap = make_icmp_pcap(tmp_path / "mild.pcap", "10.0.0.5", "10.0.0.1", gaps)

    strict = CoverTraceConfig(entropy_threshold=99.0, icmp_chi_square_threshold=50.0)
    ct_strict = CoverTrace(strict)
    found_strict = [d for f in ReplaySource(pcap).flows() if (d := ct_strict.analyze(f))]

    loose = CoverTraceConfig(entropy_threshold=99.0, icmp_chi_square_threshold=5.0)
    ct_loose = CoverTrace(loose)
    found_loose = [d for f in ReplaySource(pcap).flows() if (d := ct_loose.analyze(f))]

    assert len(found_loose) >= len(found_strict)
