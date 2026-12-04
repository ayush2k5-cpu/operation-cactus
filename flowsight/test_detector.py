import json
import logging
import math

import pytest
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from capture.replay import ReplaySource
from flowsight.detector import FlowSight, FlowSightConfig, load_config

T0 = 1_760_000_000.0
TUNNEL = "10.0.0.5"
BENIGN = "10.0.0.6"


def pkt(ts, src, sport, size=40):
    p = Ether() / IP(src=src, dst="10.0.0.53") / UDP(sport=sport, dport=53) / Raw(b"x" * size)
    p.time = ts
    return p


def flows_of(path, pkts):
    wrpcap(str(path), pkts)
    return list(ReplaySource(path).flows())


def run(detector, flows):
    return [d for f in flows if (d := detector.analyze(f))]


def long_flow(path, n=40, gap=0.5):
    return flows_of(path, [pkt(T0 + i * gap, TUNNEL, 40000) for i in range(n)])


def many_flows(path, n=40, gap=0.5, start=0.0):
    return flows_of(path, [pkt(T0 + start + i * gap, TUNNEL, 40000 + i) for i in range(n)])


def test_long_flow_tunnel_is_detected(tmp_path):
    found = run(FlowSight(FlowSightConfig()), long_flow(tmp_path / "a.pcap"))
    assert len(found) == 1
    det = found[0]
    assert det.source == "flowsight"
    assert det.entity.src_ip == TUNNEL
    assert 0.5 <= det.score <= 1.0
    assert det.threshold_used == 0.5
    assert "[stub]" not in det.label
    assert {
        "flow_avg_pkt_size_log",
        "flow_pkt_size_variance",
        "flow_iat_mean_ms",
        "flow_burst_ratio",
        "packet_count",
    } <= det.features.keys()


def test_clearer_tunnel_pattern_scores_higher(tmp_path):
    partial = run(FlowSight(FlowSightConfig()), long_flow(tmp_path / "a.pcap", gap=0.5))
    clear = run(FlowSight(FlowSightConfig()), long_flow(tmp_path / "b.pcap", gap=0.05))
    assert len(partial) == len(clear) == 1
    assert clear[0].score > partial[0].score


def test_many_one_packet_flows_tunnel_is_detected(tmp_path):
    flows = many_flows(tmp_path / "a.pcap")
    assert len(flows) == 40
    found = run(FlowSight(FlowSightConfig()), flows)
    assert [d.entity.src_ip for d in found] == [TUNNEL]


def test_human_paced_benign_traffic_is_quiet(tmp_path):
    gaps = [0.3, 4.1, 1.2, 7.5, 0.6, 2.2, 9.0, 1.1]
    pkts, t = [], 0.0
    for i in range(40):
        t += gaps[i % len(gaps)]
        pkts.append(pkt(T0 + t, BENIGN, 50000 + i, size=600))
    assert run(FlowSight(FlowSightConfig()), flows_of(tmp_path / "b.pcap", pkts)) == []


def test_below_minimum_packets_never_detects(tmp_path):
    flows = many_flows(tmp_path / "a.pcap", n=19)
    assert run(FlowSight(FlowSightConfig()), flows) == []


def test_one_detection_per_episode_then_again_after_quiet_window(tmp_path):
    first = many_flows(tmp_path / "a.pcap", n=100)
    second = many_flows(tmp_path / "b.pcap", n=40, start=200.0)
    detector = FlowSight(FlowSightConfig())
    assert len(run(detector, first)) == 1
    assert len(run(detector, second)) == 1


def test_long_flow_is_trimmed_by_packet_time(tmp_path):
    found = run(FlowSight(FlowSightConfig()), long_flow(tmp_path / "a.pcap", n=200, gap=1.0))
    assert len(found) == 1
    assert found[0].features["packet_count"] == 61.0


def test_dns_icmp_http_fields_are_ignored(tmp_path):
    flows = many_flows(tmp_path / "a.pcap")
    changed = [
        f.model_copy(update={"dns_queries": [], "icmp_ts": [], "http_header_names": ["Host"]})
        for f in flows
    ]

    def view(found):
        return [(d.score, d.label, d.features, d.threshold_used, d.ts) for d in found]

    baseline = view(run(FlowSight(FlowSightConfig()), flows))
    assert baseline
    assert view(run(FlowSight(FlowSightConfig()), changed)) == baseline


def test_missing_settings_file_gives_working_defaults(tmp_path):
    config = load_config(tmp_path / "none.toml")
    assert config == FlowSightConfig()
    assert len(run(FlowSight(config), long_flow(tmp_path / "a.pcap"))) == 1


@pytest.mark.parametrize(
    "line",
    [
        "min_packets = 50",
        "score_cut = 1.1",
        "max_mean_size = 10",
        "max_size_variance = -1",
        "max_iat_mean_ms = 10",
        "min_burst_ratio = 1.1",
        "burst_limit_ms = 1",
    ],
)
def test_settings_file_changes_behaviour(tmp_path, line):
    settings = tmp_path / "settings.toml"
    settings.write_text(line + "\n", encoding="utf-8")
    flows = long_flow(tmp_path / "a.pcap", gap=0.05)
    baseline = run(FlowSight(FlowSightConfig()), flows)
    assert [d.score for d in baseline] == [1.0]
    changed = run(FlowSight(load_config(settings)), flows)
    assert [d.score for d in changed] != [1.0]


def _write_test_model(path):
    payload = {
        "model_type": "logistic_regression",
        "feature_names": [
            "flow_avg_pkt_size_log",
            "flow_pkt_size_variance",
            "flow_iat_mean_ms",
            "flow_burst_ratio",
        ],
        # Reasonable centering and direction matching tunnel (small size, low var, low IAT, high burst)
        "scaler_mean": [5.0, 5000.0, 1500.0, 0.3],
        "scaler_scale": [0.8, 10000.0, 2000.0, 0.3],
        "coef": [-1.8, -1.2, -1.5, 1.4],
        "intercept": 0.1,
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_classifier_scores_probability_and_respects_threshold_and_episodes(tmp_path):
    model_path = _write_test_model(tmp_path / "model.json")
    detector = FlowSight(FlowSightConfig(model_path=str(model_path)))

    # Single long flow tunnel is detected with classifier label and sigmoid probability
    found = run(detector, long_flow(tmp_path / "tun.pcap", gap=0.05))
    assert len(found) == 1
    det = found[0]
    assert det.source == "flowsight"
    assert det.label == "classifier-logreg"
    assert det.threshold_used == 0.5
    assert 0.5 <= det.score < 1.0

    # Verify exact hand-computed logistic score matches Detection.score
    mean = [5.0, 5000.0, 1500.0, 0.3]
    scale = [0.8, 10000.0, 2000.0, 0.3]
    coef = [-1.8, -1.2, -1.5, 1.4]
    names = [
        "flow_avg_pkt_size_log",
        "flow_pkt_size_variance",
        "flow_iat_mean_ms",
        "flow_burst_ratio",
    ]
    z = 0.1 + sum(w * ((det.features[n] - m) / s) for n, m, s, w in zip(names, mean, scale, coef))
    assert det.score == pytest.approx(1.0 / (1.0 + math.exp(-z)), rel=1e-9)

    # Human-paced benign traffic stays below 0.5
    gaps = [0.3, 4.1, 1.2, 7.5, 0.6, 2.2, 9.0, 1.1]
    pkts, t = [], 0.0
    for i in range(40):
        t += gaps[i % len(gaps)]
        pkts.append(pkt(T0 + t, BENIGN, 50000 + i, size=600))
    assert run(detector, flows_of(tmp_path / "ben.pcap", pkts)) == []

    # Episode suppression and quiet-window reset still apply in classifier mode
    ep_det = FlowSight(FlowSightConfig(model_path=str(model_path)))
    first = many_flows(tmp_path / "ep1.pcap", n=100, gap=0.05)
    second = many_flows(tmp_path / "ep2.pcap", n=40, gap=0.05, start=200.0)
    assert len(run(ep_det, first)) == 1
    assert len(run(ep_det, second)) == 1


def test_missing_model_file_falls_back_to_rule_scorer_with_warning(tmp_path, caplog):
    missing = tmp_path / "does_not_exist.json"
    with caplog.at_level(logging.WARNING, logger="flowsight.detector"):
        detector = FlowSight(FlowSightConfig(model_path=str(missing)))

    assert any("falling back to rule scorer" in rec.message for rec in caplog.records)
    assert str(missing) in caplog.text

    found = run(detector, long_flow(tmp_path / "a.pcap", gap=0.05))
    assert len(found) == 1
    assert found[0].label == "rule-small-regular-packets"
    assert found[0].score == 1.0


def test_invalid_model_file_falls_back_safely_with_warning(tmp_path, caplog):
    bad = tmp_path / "bad_model.json"
    bad.write_text("{not valid json", encoding="utf-8")
    with caplog.at_level(logging.WARNING, logger="flowsight.detector"):
        detector = FlowSight(FlowSightConfig(model_path=str(bad)))

    assert any("falling back to rule scorer" in rec.message for rec in caplog.records)
    found = run(detector, long_flow(tmp_path / "a.pcap", gap=0.05))
    assert len(found) == 1
    assert found[0].label == "rule-small-regular-packets"


def test_settings_toml_loads_classifier_model_path(tmp_path):
    model_path = _write_test_model(tmp_path / "model.json")
    settings = tmp_path / "settings.toml"
    settings.write_text(f'model_path = "{model_path.as_posix()}"\n', encoding="utf-8")
    detector = FlowSight(load_config(settings))
    found = run(detector, long_flow(tmp_path / "a.pcap", gap=0.05))
    assert len(found) == 1
    assert found[0].label == "classifier-logreg"


def test_relative_model_path_starts_at_settings_file(tmp_path, monkeypatch):
    _write_test_model(tmp_path / "model.json")
    settings = tmp_path / "settings.toml"
    settings.write_text('model_path = "model.json"' + chr(10), encoding="utf-8")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    assert FlowSight(load_config(settings))._model is not None
