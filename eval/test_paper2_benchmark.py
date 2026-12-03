"""Verification tests for MimicNet Paper 2 measured benchmark pipeline (ticket #172)."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import pytest

import eval.benchmark_mimicnet as bm
from scripts.build_paper2_docs import build_all, render_paper2_markdown


def _docx_plain_text_and_media_count(docx_path: Path) -> tuple[str, int]:
    """Read paragraph/table text and embedded image count using stdlib zipfile."""
    with zipfile.ZipFile(docx_path) as zf:
        root = ET.fromstring(zf.read("word/document.xml"))
        text = "".join(el.text or "" for el in root.iter() if el.tag.endswith("}t"))
        media_count = sum(1 for name in zf.namelist() if name.startswith("word/media/"))
    return text, media_count


def test_benchmark_calls_real_rules_from_and_renders_consistent_markdown(tmp_path, monkeypatch):
    calls = 0
    real_rules_from = bm.rules_from

    def tracked_rules_from(session):
        nonlocal calls
        calls += 1
        return real_rules_from(session)

    monkeypatch.setattr(bm, "rules_from", tracked_rules_from)

    json_path = tmp_path / "results" / "mimicnet_benchmark.json"
    data = bm.run_benchmark(
        output_json=json_path, closed_loop_dir=tmp_path / "results", seed=42, runs=15
    )

    assert calls == 15
    assert json_path.is_file()
    assert data["metadata"]["docker_runtime_measured"] is False
    assert data["in_process_latency_ms"]["play_ssh_like_shell"]["mean_ms"] >= 0.0
    assert data["in_process_latency_ms"]["rules_from"]["mean_ms"] >= 0.0
    assert data["implementation_facts"]["unknown_command_tags_count"] == 0

    md_text = render_paper2_markdown(data)
    assert "SshLikeShell" in md_text
    assert "SCRIPTED_ATTACKER" in md_text
    assert "docker_runtime_measured = false" in md_text
    for forbidden in ("HoneypotShell", "420.00", "618.40", "curl http://c2", "async dispatcher"):
        assert forbidden not in md_text

    play_mean_str = f"{data['in_process_latency_ms']['play_ssh_like_shell']['mean_ms']:.4f}"
    rules_mean_str = f"{data['in_process_latency_ms']['rules_from']['mean_ms']:.4f}"
    assert play_mean_str in md_text
    assert rules_mean_str in md_text


def test_optional_figure_and_docx_generators_end_to_end(tmp_path):
    pytest.importorskip("matplotlib")
    pytest.importorskip("docx")
    from scripts.generate_paper2_figures import generate_figures

    json_path = tmp_path / "results" / "mimicnet_benchmark.json"
    data = bm.run_benchmark(
        output_json=json_path, closed_loop_dir=tmp_path / "results", seed=42, runs=10
    )
    figs = generate_figures(benchmark_json=json_path, output_dir=tmp_path / "results")
    assert len(figs) == 3
    for fig in figs:
        assert fig.is_file() and fig.read_bytes().startswith(b"\x89PNG")

    md_path = tmp_path / "paper" / "Paper2_MimicNet.md"
    docx_path = tmp_path / "paper" / "Operation_Cactus_Paper2_MimicNet.docx"
    build_all(
        benchmark_json=json_path,
        figures_dir=tmp_path / "results",
        md_path=md_path,
        docx_path=docx_path,
    )
    doc_text, media_count = _docx_plain_text_and_media_count(docx_path)
    assert f"{data['in_process_latency_ms']['play_ssh_like_shell']['mean_ms']:.4f}" in doc_text
    assert media_count == 3


def test_committed_paper2_artifacts_match_benchmark_json():
    json_path = Path("eval/results/mimicnet_benchmark.json")
    md_path = Path("docs/paper/Paper2_MimicNet.md")
    docx_path = Path("docs/paper/Operation_Cactus_Paper2_MimicNet.docx")
    data = json.loads(json_path.read_text(encoding="utf-8"))
    md_text = md_path.read_text(encoding="utf-8")

    play_mean_str = f"{data['in_process_latency_ms']['play_ssh_like_shell']['mean_ms']:.4f}"
    assert play_mean_str in md_text
    for fname in (
        "paper2_fig1_inprocess_latency.png",
        "paper2_fig2_closed_loop_before_after.png",
        "paper2_fig3_mitre_and_limits.png",
    ):
        fig = Path("eval/results") / fname
        assert fig.is_file() and fig.read_bytes().startswith(b"\x89PNG")

    doc_text, media_count = _docx_plain_text_and_media_count(docx_path)
    assert play_mean_str in doc_text
    assert media_count == 3
