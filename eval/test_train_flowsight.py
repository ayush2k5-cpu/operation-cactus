"""Tests for FlowSight window dataset builder and training script (ticket #55)."""

from __future__ import annotations

import json
from pathlib import Path

from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from capture.replay import ReplaySource
from eval.labels import load_labels
from eval.train_flowsight import (
    CaptureSpec,
    build_window_dataset,
    main,
    split_by_capture,
)
from flowsight.detector import FlowSight, FlowSightConfig
from flowsight.features import FLOWSIGHT_FEATURE_NAMES

T0 = 1_760_000_000.0


def _write_udp_pcap(
    path: Path,
    src_ip: str,
    dst_ip: str,
    n_packets: int,
    gap_s: float,
    payload_size: int,
    single_flow: bool = False,
) -> Path:
    pkts = []
    t = T0
    for i in range(n_packets):
        sport = 40000 if single_flow else 40000 + i
        pkt = (
            Ether()
            / IP(src=src_ip, dst=dst_ip)
            / UDP(sport=sport, dport=53)
            / Raw(b"x" * payload_size)
        )
        pkt.time = t
        pkts.append(pkt)
        t += gap_s
    wrpcap(str(path), pkts)
    return path


def _write_labels(pcap_path: Path, rows: list[tuple[str, str, str]]) -> Path:
    lab = pcap_path.with_suffix(".labels")
    lines = ["src_ip,dst_ip,label", *(f"{s},{d},{lbl}" for s, d, lbl in rows)]
    lab.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return lab


def _build_capture_set(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    # 3 tunnel captures (mix of many-flow and single-long-flow shapes)
    for idx in range(3):
        p = _write_udp_pcap(
            root / f"tunnel_{idx}.pcap",
            src_ip="10.77.0.3",
            dst_ip="10.77.0.2",
            n_packets=28 + idx * 4,
            gap_s=0.05 + idx * 0.01,
            payload_size=40 + idx * 5,
            single_flow=(idx == 2),
        )
        _write_labels(p, [("10.77.0.3", "10.77.0.2", "tunnel")])

    # 3 benign captures (larger packets, slower human-like pace)
    for idx in range(3):
        p = _write_udp_pcap(
            root / f"benign_{idx}.pcap",
            src_ip="10.77.0.3",
            dst_ip="10.77.0.4",
            n_packets=26 + idx * 3,
            gap_s=1.2 + idx * 0.2,
            payload_size=550 + idx * 40,
            single_flow=False,
        )
        _write_labels(p, [("10.77.0.3", "10.77.0.4", "benign")])
    return root


def test_window_builder_matches_live_flowsight_features(tmp_path):
    pcap = _write_udp_pcap(
        tmp_path / "tunnel_parity.pcap",
        src_ip="10.0.0.5",
        dst_ip="10.0.0.53",
        n_packets=30,
        gap_s=0.05,
        payload_size=40,
    )
    _write_labels(pcap, [("10.0.0.5", "10.0.0.53", "tunnel")])

    cfg = FlowSightConfig()
    live = FlowSight(cfg)
    live_det = next(
        d for flow in ReplaySource(pcap).flows() if (d := live.analyze(flow)) is not None
    )

    samples, _ = build_window_dataset([CaptureSpec(pcap=pcap, provenance="tool_generated")], cfg)
    # 30 flows with min_packets=20 yields 11 windows (flows 20..30), without Episode suppression
    assert len(samples) == 11
    first_window = dict(zip(FLOWSIGHT_FEATURE_NAMES, samples[0].features, strict=True))
    for name in FLOWSIGHT_FEATURE_NAMES:
        assert first_window[name] == live_det.features[name]


def test_one_command_builds_trains_and_writes_model_and_metrics(tmp_path):
    data_dir = _build_capture_set(tmp_path / "real_caps")
    model_out = tmp_path / "out" / "model.json"
    results_dir = tmp_path / "results"

    rc = main(
        [
            "--real-dir",
            str(data_dir),
            "--seed",
            "42",
            "--model-out",
            str(model_out),
            "--results-dir",
            str(results_dir),
        ]
    )
    assert rc == 0
    assert model_out.is_file()

    metrics_json = results_dir / "flowsight_real_metrics.json"
    metrics_csv = results_dir / "flowsight_real_metrics.csv"
    assert metrics_json.is_file()
    assert metrics_csv.is_file()

    model = json.loads(model_out.read_text(encoding="utf-8"))
    assert model["model_type"] == "logistic_regression"
    assert model["feature_names"] == list(FLOWSIGHT_FEATURE_NAMES)
    assert len(model["scaler_mean"]) == 4
    assert len(model["scaler_scale"]) == 4
    assert len(model["coef"]) == 4
    assert model["seed"] == 42

    metrics = json.loads(metrics_json.read_text(encoding="utf-8"))
    assert metrics["dataset_type"] == "real"
    assert metrics["seed"] == 42
    assert set(metrics["train_captures"]).isdisjoint(set(metrics["test_captures"]))
    assert metrics["metrics"]["precision"] is not None
    assert metrics["metrics"]["recall"] is not None
    assert metrics["metrics"]["f1"] is not None
    assert metrics["metrics"]["roc_auc"] is not None
    provenances = {c["provenance"] for c in metrics["captures"]}
    assert provenances == {"tool_generated", "generated_benign"}


def test_same_seed_gives_byte_identical_model_and_metrics(tmp_path):
    data_dir = _build_capture_set(tmp_path / "real_caps")

    m1, r1 = tmp_path / "m1.json", tmp_path / "r1"
    m2, r2 = tmp_path / "m2.json", tmp_path / "r2"

    assert (
        main(
            [
                "--real-dir",
                str(data_dir),
                "--seed",
                "99",
                "--model-out",
                str(m1),
                "--results-dir",
                str(r1),
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "--real-dir",
                str(data_dir),
                "--seed",
                "99",
                "--model-out",
                str(m2),
                "--results-dir",
                str(r2),
            ]
        )
        == 0
    )

    assert m1.read_bytes() == m2.read_bytes()
    assert (r1 / "flowsight_real_metrics.json").read_bytes() == (
        r2 / "flowsight_real_metrics.json"
    ).read_bytes()
    assert (r1 / "flowsight_real_metrics.csv").read_bytes() == (
        r2 / "flowsight_real_metrics.csv"
    ).read_bytes()


def test_capture_split_never_leaks_test_capture_into_training(tmp_path):
    data_dir = _build_capture_set(tmp_path / "caps")
    specs = [
        CaptureSpec(
            pcap=p, provenance="generated_benign" if "benign" in p.name else "tool_generated"
        )
        for p in sorted(data_dir.glob("*.pcap"))
    ]
    samples, meta = build_window_dataset(specs)
    train_ids, test_ids = split_by_capture(meta, seed=42, test_ratio=0.33)

    assert set(train_ids).isdisjoint(set(test_ids))
    assert set(train_ids) | set(test_ids) == set(meta)
    train_sample_caps = {s.capture_id for s in samples if s.capture_id in set(train_ids)}
    test_sample_caps = {s.capture_id for s in samples if s.capture_id in set(test_ids)}
    assert train_sample_caps.isdisjoint(test_sample_caps)


def test_crafted_results_written_separately_and_tagged_crafted(tmp_path):
    crafted_dir = _build_capture_set(tmp_path / "crafted")
    model_out = tmp_path / "model.json"
    results_dir = tmp_path / "results"

    rc = main(
        [
            "--crafted-dir",
            str(crafted_dir),
            "--seed",
            "42",
            "--model-out",
            str(model_out),
            "--results-dir",
            str(results_dir),
        ]
    )
    assert rc == 0
    assert (results_dir / "flowsight_crafted_metrics.json").is_file()
    assert (results_dir / "flowsight_crafted_metrics.csv").is_file()
    assert not (results_dir / "flowsight_real_metrics.json").exists()

    payload = json.loads(
        (results_dir / "flowsight_crafted_metrics.json").read_text(encoding="utf-8")
    )
    assert payload["dataset_type"] == "crafted"
    assert payload["data_label"] == "synthetic"
    assert all(c["provenance"] == "crafted" for c in payload["captures"])


def test_stops_cleanly_when_insufficient_real_tunnel_data(tmp_path, capsys):
    only_one_dir = tmp_path / "partial_real"
    only_one_dir.mkdir()
    p_tun = _write_udp_pcap(
        only_one_dir / "tunnel_only.pcap", "10.77.0.3", "10.77.0.2", 30, 0.05, 40
    )
    _write_labels(p_tun, [("10.77.0.3", "10.77.0.2", "tunnel")])
    p_ben = _write_udp_pcap(
        only_one_dir / "benign_only.pcap", "10.77.0.3", "10.77.0.4", 30, 1.0, 500
    )
    _write_labels(p_ben, [("10.77.0.3", "10.77.0.4", "benign")])

    model_out = tmp_path / "should_not_exist.json"
    results_dir = tmp_path / "results"

    rc = main(
        [
            "--real-dir",
            str(only_one_dir),
            "--model-out",
            str(model_out),
            "--results-dir",
            str(results_dir),
        ]
    )
    assert rc != 0
    err = capsys.readouterr().err
    assert "Insufficient verified real/tool-generated captures" in err
    assert "Refusing to fall back to crafted pcaps" in err
    assert not model_out.exists()
    assert not (results_dir / "flowsight_real_metrics.json").exists()


def test_default_repo_dirs_stop_when_cic_dataset_missing(tmp_path, monkeypatch, capsys):
    import shutil

    single_pair_lab = tmp_path / "single_pair_lab"
    single_pair_lab.mkdir()
    for name in (
        "tunnel_dns_tool.pcap",
        "tunnel_dns_tool.labels",
        "benign_dns_generated.pcap",
        "benign_dns_generated.labels",
    ):
        shutil.copy2(Path("data/test") / name, single_pair_lab / name)
    monkeypatch.setattr("eval.train_flowsight.DEFAULT_LAB_DIR", single_pair_lab)
    monkeypatch.setattr("eval.train_flowsight.DEFAULT_CIC_DIR", tmp_path / "missing_cic")
    monkeypatch.setattr("eval.train_flowsight.DEFAULT_MODEL_OUT", tmp_path / "model.json")
    monkeypatch.setattr("eval.train_flowsight.DEFAULT_RESULTS_DIR", tmp_path / "results")

    rc = main([])
    assert rc == 2
    err = capsys.readouterr().err
    assert "Insufficient verified real/tool-generated captures" in err
    assert not (tmp_path / "model.json").exists()


def test_local_test_labels_match_pcaps():
    tun_labels = load_labels("data/test/tunnel_dns_tool.labels")
    ben_labels = load_labels("data/test/benign_dns_generated.labels")
    assert tun_labels == {("10.77.0.3", "10.77.0.2"): "tunnel"}
    assert ben_labels == {("10.77.0.3", "10.77.0.4"): "benign"}
    for pcap in sorted(Path("data/test").glob("*.pcap")):
        assert pcap.stat().st_size < 5 * 1024 * 1024
        assert pcap.with_suffix(".labels").is_file()
