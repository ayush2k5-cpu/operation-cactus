"""Tests for ticket #47: episodes, skip-list and DNS shape rules.

Every test uses the CoverTrace entry point fed by flows from ReplaySource
on pcaps built by scapy inside the test.
"""

import random

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from capture.replay import ReplaySource
from covertrace.detector import CoverTrace, CoverTraceConfig

T0 = 1_760_000_000.0
ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"
ENCODED_55 = "pix6ea6qom66zjojyaekctbr6y3z4ixgci7nq3t2yw2ovbrkugnrshe"


def make_dns_pcap(path, src, qnames, gap=0.5, dst="10.0.0.53", qtypes=None):
    """Build a pcap with one DNS query per packet."""
    pkts = []
    for i, qname in enumerate(qnames):
        qtype = "A"
        if qtypes and i < len(qtypes):
            qtype = qtypes[i]
        pkt = (
            Ether()
            / IP(src=src, dst=dst)
            / UDP(sport=40000 + i, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=qname, qtype=qtype))
        )
        pkt.time = T0 + i * gap
        pkts.append(pkt)
    wrpcap(str(path), pkts)
    return path


def tunnel_names(n, seed=1):
    rng = random.Random(seed)
    return ["".join(rng.choice(ALPHABET) for _ in range(32)) + ".t.example.test." for _ in range(n)]


def run(pcap, config=None):
    ct = CoverTrace(config)
    return [d for f in ReplaySource(pcap).flows() if (d := ct.analyze(f))]


# --- Episode tests ---


def test_entity_flagged_then_suppressed(tmp_path):
    """After a flag, more traffic from the same Entity raises nothing."""
    names = tunnel_names(50, seed=10)
    pcap = make_dns_pcap(tmp_path / "ep.pcap", "10.0.0.5", names, gap=0.3)
    found = run(pcap)
    assert len(found) == 1


def test_entity_reflagged_after_quiet_window(tmp_path):
    """After a full quiet window, the same Entity can be flagged again."""
    batch1 = tunnel_names(30, seed=20)
    quiet_gap = 65.0
    batch2 = tunnel_names(30, seed=21)

    pkts = []
    for i, qname in enumerate(batch1):
        pkt = (
            Ether()
            / IP(src="10.0.0.5", dst="10.0.0.53")
            / UDP(sport=40000 + i, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=qname))
        )
        pkt.time = T0 + i * 0.5
        pkts.append(pkt)

    batch2_start = T0 + len(batch1) * 0.5 + quiet_gap
    for i, qname in enumerate(batch2):
        pkt = (
            Ether()
            / IP(src="10.0.0.5", dst="10.0.0.53")
            / UDP(sport=50000 + i, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=qname))
        )
        pkt.time = batch2_start + i * 0.5
        pkts.append(pkt)

    pcap = tmp_path / "re.pcap"
    wrpcap(str(pcap), pkts)

    found = run(pcap)
    assert len(found) == 2
    assert found[0].entity.src_ip == "10.0.0.5"
    assert found[1].entity.src_ip == "10.0.0.5"


def test_entity_not_reflagged_without_quiet_window(tmp_path):
    """Without a full quiet window, the Entity stays suppressed."""
    batch1 = tunnel_names(30, seed=30)
    short_gap = 30.0
    batch2 = tunnel_names(30, seed=31)

    pkts = []
    for i, qname in enumerate(batch1):
        pkt = (
            Ether()
            / IP(src="10.0.0.5", dst="10.0.0.53")
            / UDP(sport=40000 + i, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=qname))
        )
        pkt.time = T0 + i * 0.5
        pkts.append(pkt)

    batch2_start = T0 + len(batch1) * 0.5 + short_gap
    for i, qname in enumerate(batch2):
        pkt = (
            Ether()
            / IP(src="10.0.0.5", dst="10.0.0.53")
            / UDP(sport=50000 + i, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=qname))
        )
        pkt.time = batch2_start + i * 0.5
        pkts.append(pkt)

    pcap = tmp_path / "nore.pcap"
    wrpcap(str(pcap), pkts)

    found = run(pcap)
    assert len(found) == 1


def test_skipped_traffic_does_not_keep_episode_alive(tmp_path):
    """CDN-style queries after a flag should not prevent episode reset."""
    config = CoverTraceConfig(skip_suffixes=["cloudfront.net"])
    tunnel = tunnel_names(30, seed=50)
    cdn_names = ["d111111abcdef8.cloudfront.net."] * 10
    tunnel2 = tunnel_names(30, seed=51)

    pkts = []
    for i, qname in enumerate(tunnel):
        pkt = (
            Ether()
            / IP(src="10.0.0.5", dst="10.0.0.53")
            / UDP(sport=40000 + i, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=qname))
        )
        pkt.time = T0 + i * 0.5
        pkts.append(pkt)

    # CDN queries during the quiet gap — should NOT keep the episode alive
    cdn_start = T0 + len(tunnel) * 0.5 + 10.0
    for i, qname in enumerate(cdn_names):
        pkt = (
            Ether()
            / IP(src="10.0.0.5", dst="10.0.0.53")
            / UDP(sport=45000 + i, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=qname))
        )
        pkt.time = cdn_start + i * 5.0
        pkts.append(pkt)

    # Second tunnel batch after quiet window from last non-skipped traffic
    tunnel2_start = T0 + len(tunnel) * 0.5 + 65.0
    for i, qname in enumerate(tunnel2):
        pkt = (
            Ether()
            / IP(src="10.0.0.5", dst="10.0.0.53")
            / UDP(sport=50000 + i, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=qname))
        )
        pkt.time = tunnel2_start + i * 0.5
        pkts.append(pkt)

    pcap = tmp_path / "cdn_gap.pcap"
    wrpcap(str(pcap), pkts)

    ct = CoverTrace(config)
    found = [d for f in ReplaySource(pcap).flows() if (d := ct.analyze(f))]
    assert len(found) == 2, f"Expected 2 detections (re-flag after quiet), got {len(found)}"


def test_two_entities_independent(tmp_path):
    """Entity A being flagged does not suppress Entity B."""
    names_a = tunnel_names(30, seed=70)
    names_b = tunnel_names(30, seed=71)

    pkts = []
    for i, qname in enumerate(names_a):
        pkt = (
            Ether()
            / IP(src="10.0.0.5", dst="10.0.0.53")
            / UDP(sport=40000 + i, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=qname))
        )
        pkt.time = T0 + i * 0.5
        pkts.append(pkt)

    b_start = T0 + len(names_a) * 0.5 + 5.0
    for i, qname in enumerate(names_b):
        pkt = (
            Ether()
            / IP(src="10.0.0.6", dst="10.0.0.53")
            / UDP(sport=45000 + i, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=qname))
        )
        pkt.time = b_start + i * 0.5
        pkts.append(pkt)

    pcap = tmp_path / "multi.pcap"
    wrpcap(str(pcap), pkts)

    found = run(pcap)
    assert len(found) == 2
    srcs = {d.entity.src_ip for d in found}
    assert srcs == {"10.0.0.5", "10.0.0.6"}


def test_non_dns_traffic_does_not_keep_episode_alive(tmp_path):
    """HTTP/TCP to the same Entity should not prevent DNS episode reset."""
    tunnel = tunnel_names(30, seed=60)
    tunnel2 = tunnel_names(30, seed=61)

    pkts = []
    for i, qname in enumerate(tunnel):
        pkt = (
            Ether()
            / IP(src="10.0.0.5", dst="10.0.0.53")
            / UDP(sport=40000 + i, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=qname))
        )
        pkt.time = T0 + i * 0.5
        pkts.append(pkt)

    tcp_start = T0 + len(tunnel) * 0.5 + 10.0
    for i in range(20):
        pkt = (
            Ether()
            / IP(src="10.0.0.5", dst="10.0.0.53")
            / TCP(sport=50000 + i, dport=443, flags="S")
        )
        pkt.time = tcp_start + i * 2.0
        pkts.append(pkt)

    tunnel2_start = T0 + len(tunnel) * 0.5 + 65.0
    for i, qname in enumerate(tunnel2):
        pkt = (
            Ether()
            / IP(src="10.0.0.5", dst="10.0.0.53")
            / UDP(sport=55000 + i, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=qname))
        )
        pkt.time = tunnel2_start + i * 0.5
        pkts.append(pkt)

    pcap = tmp_path / "nondns.pcap"
    wrpcap(str(pcap), pkts)

    ct = CoverTrace()
    found = [d for f in ReplaySource(pcap).flows() if (d := ct.analyze(f))]
    assert len(found) == 2, f"Expected 2 (re-flag after quiet DNS), got {len(found)}"


def test_rule_fires_on_skipped_dns(tmp_path):
    """An src_ip rule still fires even when all queries match the skip-list."""
    from contracts.models import Rule

    config = CoverTraceConfig(skip_suffixes=["cloudfront.net"])
    rule = Rule(
        rule_id="r-test-1",
        target="covertrace",
        type="ioc",
        match={"src_ip": "10.0.0.5"},
        session_id="s-test",
        status="active",
    )
    names = ["d111111abcdef8.cloudfront.net."] * 5
    pcap = make_dns_pcap(tmp_path / "rskip.pcap", "10.0.0.5", names, gap=0.5)
    ct = CoverTrace(config, rules=[rule])
    found = [d for f in ReplaySource(pcap).flows() if (d := ct.analyze(f))]
    assert len(found) == 1
    assert found[0].label == "rule:r-test-1"


# --- Skip-list tests ---


def test_skiplist_names_not_flagged(tmp_path):
    """Names matching skip suffixes never raise a Detection."""
    config = CoverTraceConfig(skip_suffixes=["cloudfront.net", ".local"])
    names = ["d111111abcdef8.cloudfront.net."] * 30
    pcap = make_dns_pcap(tmp_path / "skip.pcap", "10.0.0.5", names, gap=0.3)
    assert run(pcap, config) == []


def test_skiplist_local_not_flagged(tmp_path):
    config = CoverTraceConfig(skip_suffixes=[".local"])
    names = ["myprinter.local."] * 30
    pcap = make_dns_pcap(tmp_path / "local.pcap", "10.0.0.5", names, gap=0.3)
    assert run(pcap, config) == []


def test_skiplist_same_shape_unlisted_suffix_flagged(tmp_path):
    """The same random-looking name on an unlisted suffix does fire."""
    config = CoverTraceConfig(skip_suffixes=["cloudfront.net"])
    names = tunnel_names(30, seed=40)
    pcap = make_dns_pcap(tmp_path / "noskip.pcap", "10.0.0.5", names, gap=0.3)
    found = run(pcap, config)
    assert len(found) == 1


def test_skiplist_mixed_flow_not_all_skipped(tmp_path):
    """If not ALL queries match the skip-list, the flow is not skipped."""
    config = CoverTraceConfig(skip_suffixes=["cloudfront.net"])
    rng = random.Random(41)
    names = []
    for i in range(30):
        if i % 3 == 0:
            names.append("d111111abcdef8.cloudfront.net.")
        else:
            names.append("".join(rng.choice(ALPHABET) for _ in range(32)) + ".t.evil.test.")
    pcap = make_dns_pcap(tmp_path / "mix.pcap", "10.0.0.5", names, gap=0.3)
    found = run(pcap, config)
    assert len(found) == 1


# --- DNS shape rule tests ---


def test_shape_long_names_fire(tmp_path):
    """DNS names longer than 50 characters trigger the shape checker."""
    names = [f"{ENCODED_55}.tunnel.example.test."] * 25
    config = CoverTraceConfig(entropy_threshold=99.0)
    pcap = make_dns_pcap(tmp_path / "long.pcap", "10.0.0.5", names, gap=0.3, qtypes=["MX"] * 25)
    found = run(pcap, config)
    assert len(found) == 1
    det = found[0]
    assert det.label == "dns-shape"
    assert det.features["shape_long_names"] > 0


def test_shape_long_words_and_hex_names_stay_quiet(tmp_path):
    """Long names made of words or hex hashes stay under the entropy bar, whatever the type."""
    words = "the-quarterly-engineering-newsletter-archive-123.campus.example.test."
    names = [f"{'ab' * 27}.tunnel.example.test."] * 13 + [words] * 12
    config = CoverTraceConfig(entropy_threshold=99.0)
    for qtype in ("A", "AAAA"):
        pcap = make_dns_pcap(
            tmp_path / f"long_{qtype}.pcap", "10.0.0.5", names, gap=2.0, qtypes=[qtype] * 25
        )
        assert run(pcap, config) == []


def test_shape_long_encoded_names_over_a_still_fire(tmp_path):
    """Long names with an encoded-looking first label count even when asked as A."""
    names = [f"{ENCODED_55}.tunnel.example.test."] * 25
    pcap = make_dns_pcap(tmp_path / "b32.pcap", "10.0.0.5", names, gap=0.3)
    found = run(pcap, CoverTraceConfig(entropy_threshold=99.0))
    assert len(found) == 1 and found[0].label == "dns-shape"


def test_shape_long_names_quiet_when_short(tmp_path):
    """Short DNS names do not trigger the shape checker (spread out to avoid burst)."""
    names = ["short.example.test."] * 25
    config = CoverTraceConfig(entropy_threshold=99.0)
    pcap = make_dns_pcap(tmp_path / "short.pcap", "10.0.0.5", names, gap=2.0)
    assert run(pcap, config) == []


def test_shape_txt_null_ratio_fires(tmp_path):
    """More than half TXT/NULL queries trigger the shape checker."""
    names = ["query.example.test."] * 25
    qtypes = ["TXT"] * 15 + ["A"] * 10
    config = CoverTraceConfig(entropy_threshold=99.0)
    pcap = make_dns_pcap(tmp_path / "txt.pcap", "10.0.0.5", names, gap=0.3, qtypes=qtypes)
    found = run(pcap, config)
    assert len(found) == 1
    assert found[0].features["shape_txt_null_frac"] > 0.5


def test_shape_txt_null_quiet_when_low(tmp_path):
    """Low TXT/NULL ratio stays quiet (spread out to avoid burst)."""
    names = ["query.example.test."] * 25
    qtypes = ["A"] * 25
    config = CoverTraceConfig(entropy_threshold=99.0)
    pcap = make_dns_pcap(tmp_path / "notxt.pcap", "10.0.0.5", names, gap=2.0, qtypes=qtypes)
    assert run(pcap, config) == []


def test_shape_burst_alone_does_not_fire(tmp_path):
    """Burst alone (short names, normal types) does not trigger the shape checker."""
    names = ["q.example.test."] * 25
    config = CoverTraceConfig(entropy_threshold=99.0)
    pcap = make_dns_pcap(tmp_path / "burst.pcap", "10.0.0.5", names, gap=0.3)
    assert run(pcap, config) == []


def test_shape_burst_boosts_primary_signal(tmp_path):
    """Burst alongside TXT queries fires with both features recorded."""
    names = ["query.example.test."] * 25
    qtypes = ["TXT"] * 25
    config = CoverTraceConfig(entropy_threshold=99.0)
    pcap = make_dns_pcap(tmp_path / "combo.pcap", "10.0.0.5", names, gap=0.3, qtypes=qtypes)
    found = run(pcap, config)
    assert len(found) == 1
    assert found[0].features["shape_burst"] == 1.0
    assert found[0].features["shape_txt_null_frac"] > 0.5


def test_shape_burst_quiet_when_slow(tmp_path):
    """Slow queries (spread out) do not trigger burst rule."""
    names = ["q.example.test."] * 25
    config = CoverTraceConfig(entropy_threshold=99.0)
    pcap = make_dns_pcap(tmp_path / "slow.pcap", "10.0.0.5", names, gap=2.0)
    assert run(pcap, config) == []


# --- Settings tests ---


def test_shape_settings_change_behaviour(tmp_path):
    """Changing shape settings changes what triggers."""
    # "a"*30 + ".t.test." stripped = 38 chars, under default 50 but over 30
    label = "qwb5pdkhx6pygpan2rlykei4iiaann"
    names = [f"{label}.t.test."] * 25
    default_config = CoverTraceConfig(entropy_threshold=99.0)
    pcap = make_dns_pcap(tmp_path / "cfg.pcap", "10.0.0.5", names, gap=2.0, qtypes=["MX"] * 25)
    assert run(pcap, default_config) == []

    low_config = CoverTraceConfig(entropy_threshold=99.0, shape_min_name_len=30)
    assert len(run(pcap, low_config)) == 1
