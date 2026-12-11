import random
from datetime import UTC, datetime, timedelta

from contracts.models import DnsQuery, FlowRecord
from covertrace.dns import DnsEntropyConfig, DnsEntropyDetector

T0 = datetime(2026, 12, 8, tzinfo=UTC)


def hex_labels(count: int, length: int, seed: int = 1) -> list[str]:
    rng = random.Random(seed)
    return ["".join(rng.choice("0123456789abcdef") for _ in range(length)) for _ in range(count)]


def detect(labels: list[str], qtype: str = "TXT", **config):
    detector = DnsEntropyDetector(DnsEntropyConfig(**config))
    queries = [
        DnsQuery(qname=f"{label}.t.example.test.", qtype=qtype, ts=T0 + timedelta(seconds=i))
        for i, label in enumerate(labels)
    ]
    flow = FlowRecord(
        flow_id="f-1",
        src_ip="10.0.0.5",
        dst_ip="10.0.0.53",
        proto="udp",
        start_ts=T0,
        end_ts=queries[-1].ts,
        pkt_count=0,
        byte_count=0,
        pkt_sizes=[],
        iat_ms=[],
        dns_queries=queries,
        icmp_ts=[],
    )
    return detector.analyze(flow)


def test_long_distinct_hex_names_score_against_the_hex_maximum():
    found = detect(hex_labels(30, 34))
    assert found is not None
    assert found.label == "dns-hex-entropy"
    assert found.score >= 0.7


def test_hex_rule_ignores_a_learned_limit_above_hex_entropy():
    found = detect(hex_labels(30, 34), entropy_threshold=4.1)
    assert found is not None and found.score >= 0.7


def test_short_hex_names_score_as_before():
    found = detect(hex_labels(30, 18))
    assert found is None or found.label == "dns-high-entropy" and found.score < 0.7


def test_repeated_hex_names_score_as_before():
    found = detect(hex_labels(1, 34) * 30)
    assert found is None or found.label == "dns-high-entropy" and found.score < 0.7


def test_case_variants_of_one_name_are_not_distinct():
    name = hex_labels(1, 34)[0]
    found = detect([name, name.upper()] * 15)
    assert found is None or found.label != "dns-hex-entropy"


def test_short_labels_do_not_dilute_the_hex_score():
    found = detect(hex_labels(26, 34) + ["www"] * 4)
    assert found is not None and found.score >= 0.7


def test_a_record_hex_names_are_not_hex_tunnel_evidence():
    found = detect(hex_labels(30, 34), qtype="A")
    assert found is None or found.label != "dns-hex-entropy"


def test_aaaa_record_hex_names_are_not_hex_tunnel_evidence():
    found = detect(hex_labels(30, 34), qtype="AAAA")
    assert found is None or found.label != "dns-hex-entropy"


def test_hex_names_over_other_record_types_still_score():
    for qtype in ("CNAME", "MX", "NULL"):
        found = detect(hex_labels(30, 34), qtype=qtype)
        assert found is not None and found.label == "dns-hex-entropy"
