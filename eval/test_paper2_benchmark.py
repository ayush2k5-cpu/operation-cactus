"""Verification tests for MimicNet Paper 2 measured benchmark pipeline (ticket #172)."""

from __future__ import annotations

import json
from pathlib import Path

from docx import Document

import eval.benchmark_mimicnet as bm
from scripts.build_paper2_docs import build_all
from scripts.generate_paper2_figures import generate_figures


def test_benchmark_calls_real_rules_from_and_generates_end_to_end_paper2(tmp_path, monkeypatch):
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

    figs = generate_figures(benchmark_json=json_path, output_dir=tmp_path / "results")
    assert len(figs) == 3
    for fig in figs:
        assert fig.is_file() and fig.stat().st_size > 5000

    md_path = tmp_path / "paper" / "Paper2_MimicNet.md"
    docx_path = tmp_path / "paper" / "Operation_Cactus_Paper2_MimicNet.docx"
    build_all(
        benchmark_json=json_path,
        figures_dir=tmp_path / "results",
        md_path=md_path,
        docx_path=docx_path,
    )

    md_text = md_path.read_text(encoding="utf-8")
    # Real code symbols + disclosures present, banned fabricated claims absent
    assert "SshLikeShell" in md_text
    assert "SCRIPTED_ATTACKER" in md_text
    assert "docker_runtime_measured = false" in md_text
    for forbidden in ("HoneypotShell", "420.00", "618.40", "curl http://c2", "async dispatcher"):
        assert forbidden not in md_text

    # Exact measured latency and closed-loop values appear in both Markdown and Word
    play_mean_str = f"{data['in_process_latency_ms']['play_ssh_like_shell']['mean_ms']:.4f}"
    rules_mean_str = f"{data['in_process_latency_ms']['rules_from']['mean_ms']:.4f}"
    assert play_mean_str in md_text
    assert rules_mean_str in md_text

    doc = Document(str(docx_path))
    doc_text = "\n".join(p.text for p in doc.paragraphs)
    for tbl in doc.tables:
        for row in tbl.rows:
            doc_text += "\n" + " ".join(c.text for c in row.cells)
    assert play_mean_str in doc_text
    assert rules_mean_str in doc_text
    assert len(doc.inline_shapes) == 3


def test_committed_paper2_artifacts_match_benchmark_json():
    json_path = Path("eval/results/mimicnet_benchmark.json")
    md_path = Path("docs/paper/Paper2_MimicNet.md")
    docx_path = Path("docs/paper/Operation_Cactus_Paper2_MimicNet.docx")
    data = json.loads(json_path.read_text(encoding="utf-8"))
    md_text = md_path.read_text(encoding="utf-8")

    play_mean_str = f"{data['in_process_latency_ms']['play_ssh_like_shell']['mean_ms']:.4f}"
    assert play_mean_str in md_text
    assert docx_path.is_file() and docx_path.stat().st_size > 20_000
    for fname in (
        "paper2_fig1_inprocess_latency.png",
        "paper2_fig2_closed_loop_before_after.png",
        "paper2_fig3_mitre_and_limits.png",
    ):
        assert (Path("eval/results") / fname).is_file()
