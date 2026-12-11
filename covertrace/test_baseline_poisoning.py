"""The traffic being judged must not set its own limit, and a weak flag must not hide a strong one."""

import base64
import random
from datetime import UTC, datetime, timedelta

from contracts.models import DnsQuery, FlowRecord
from covertrace.detector import CoverTrace, CoverTraceConfig

T0 = datetime(2026, 1, 1, tzinfo=UTC)
# the long-name rule counts a name only when its first label looks like encoded data
ENCODED = "ptgz6jfebzsdoxrlgqnbqrmktsxfvyplp6rftastm23s3"
LONG_NAME = ENCODED + ".example.com"


def flow(names, start=0, qtype="MX"):
    # MX: A and AAAA lookups are exempt from the hex and long-name rules
    queries = [
        DnsQuery(ts=T0 + timedelta(seconds=start + i), qname=n, qtype=qtype)
        for i, n in enumerate(names)
    ]
    return FlowRecord(
        flow_id="f",
        src_ip="10.0.0.5",
        dst_ip="10.0.0.53",
        src_port=40000,
        dst_port=53,
        proto="udp",
        start_ts=queries[0].ts,
        end_ts=queries[-1].ts,
        pkt_count=len(queries),
        byte_count=80 * len(queries),
        pkt_sizes=[80] * len(queries),
        iat_ms=[],
        dns_queries=queries,
        icmp_ts=[],
        http_header_names=[],
    )


def hex_names(n, seed=1):
    rng = random.Random(seed)
    return [rng.randbytes(20).hex() + ".t.test" for _ in range(n)]


def base32_names(n, seed=1):
    rng = random.Random(seed)
    return [base64.b32encode(rng.randbytes(25)).decode().lower() + ".t.test" for _ in range(n)]


def test_one_big_tunnel_flow_does_not_raise_its_own_limit():
    found = CoverTrace().analyze(flow(base32_names(300)))
    assert found.label == "dns-high-entropy"
    assert found.threshold_used == 3.5


def test_flagged_flow_never_enters_the_baseline():
    engine = CoverTrace()
    assert engine.analyze(flow(hex_names(300))) is not None
    assert engine._baseline.total_count == 0


def test_strong_tunnel_after_weak_flag_is_raised_once():
    engine = CoverTrace()
    weak = engine.analyze(flow(["www.example.com"] * 19 + [LONG_NAME]))
    assert weak.score < 0.7

    strong_names = [n.replace(".t.test", "") + "." + "b" * 30 + ".t.test" for n in base32_names(60)]
    strong = engine.analyze(flow(strong_names[:40], start=25))
    assert strong.score >= 0.7
    assert strong.detection_id != weak.detection_id

    assert engine.analyze(flow(strong_names[:5], start=66)) is None


def test_weak_traffic_after_weak_flag_stays_suppressed():
    engine = CoverTrace()
    assert engine.analyze(flow(["www.example.com"] * 19 + [LONG_NAME])) is not None
    assert engine.analyze(flow(["www.example.com"] * 5, start=25)) is None


def test_raise_score_is_a_setting():
    engine = CoverTrace(CoverTraceConfig(episode_raise_score=0.0))
    assert engine.analyze(flow(["www.example.com"] * 19 + [LONG_NAME])) is not None
    assert engine.analyze(flow([ENCODED + "f7qcaj6xubr7m2gm.t.test"] * 20, start=25)) is None
