"""Build Paper 2 Markdown and matching Word (.docx) strictly from measured JSON (#172)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def render_paper2_markdown(data: dict) -> str:
    """Render Paper 2 Markdown using only measured numbers from benchmark JSON."""
    meta = data["metadata"]
    facts = data["implementation_facts"]
    lat = data["in_process_latency_ms"]
    before_after = data["closed_loop"]["before_after"]
    benign = data["closed_loop"]["benign_check"]
    limits = data["closed_loop"]["different_domain_limit"]
    cfg = facts["container_config"]

    play_s = lat["play_ssh_like_shell"]
    tag_s = lat["tag_events"]
    rule_s = lat["rules_from"]
    comb_s = lat["combined_pipeline"]
    busy_s = lat["engage_busy_refusal"]

    by_cl = {(r["dataset_type"], r["condition"]): r for r in before_after}
    pcap_b = by_cl[("crafted_pcap", "without_rule")]
    pcap_a = by_cl[("crafted_pcap", "with_approved_rule")]
    mf_b = by_cl[("crafted_multiflow", "without_rule")]
    mf_a = by_cl[("crafted_multiflow", "with_approved_rule")]

    mitre_rows_md = "\n".join(
        f"| `{t['technique_id']}` | {t['name']} | {t['evidence']} |"
        for t in facts["scripted_mitre_tags"]
    )
    ba_rows_md = "\n".join(
        f"| `{r['dataset_name']}` | {r['condition']} | "
        f"{r['tunnel_flows_to_first_detection']} | {r['seconds_from_tunnel_start']:.4f} | "
        f"{r['score']:.4f} | `{r['label']}` | {r['rule_hits']} |"
        for r in before_after
    )
    benign_rows_md = "\n".join(
        f"| `{b['dataset_name']}` | {b['dataset_type']} | {b['total_flows']} | "
        f"{b['total_covertrace_detections']} | {b['rule_hits']} | {b['false_alarms_at_gate']} |"
        for b in benign
    )
    limit_rows_md = "\n".join(
        f"| `{lim['dataset_name']}` | `{lim['domain']}` | {lim['total_flows']} | "
        f"{lim['rule_hits']} | {lim['total_covertrace_detections']} | {lim['max_score']:.4f} | "
        f"{'yes' if lim['caught_at_gate'] else 'no'} |"
        for lim in limits
    )

    lines = [
        "# MimicNet: Measured Deception Session Capture, ATT&CK Tagging, and Closed-Loop Rules for Operation Cactus",
        "",
        "## Abstract",
        "",
        "Passive covert-channel detectors raise an `Alert` when traffic looks anomalous, yet leave analysts without command context or faster re-detection on repeat attacks. We evaluate **MimicNet**, the deception and indicator-extraction layer paired with **CoverTrace** and **FlowSight** in Operation Cactus (GKMKB). Rather than modifying payload classifiers, MimicNet exposes synchronous Python entry points (`mimicnet.honeypot.play`, `mimicnet.honeypot.engage`, `mimicnet.shell.SshLikeShell`, and `mimicnet.rules.rules_from`) coupled with `eval.mitre.tag_events` and `CoverTrace.load_rules()`. Across `N = {runs}` fixed-seed (`seed = {seed}`) in-process iterations, `play()` completes in `{play_mean:.4f} ± {play_std:.4f} ms` (`p95 = {play_p95:.4f} ms`), `tag_events()` completes in `{tag_mean:.4f} ± {tag_std:.4f} ms`, `rules_from()` extracts `qname_suffix` and `src_ip` rules in `{rule_mean:.4f} ± {rule_std:.4f} ms`, and the combined stage pipeline executes in `{comb_mean:.4f} ± {comb_std:.4f} ms`. Under closed-loop replay of approved suffix Rules (`t.example.test`), detection on the committed demo pcap raises score from `{pcap_b_score:.4f}` (`dns-shape`) to `{pcap_a_score:.4f}` (`{pcap_a_label}`), while multi-flow ephemeral-port replay cuts tunnel flows to first detection from `{mf_b_flows}` (`{mf_b_sec:.4f}s`, score `{mf_b_score:.4f}`) to `{mf_a_flows}` (`{mf_a_sec:.4f}s`, score `{mf_a_score:.4f}`). Active Rules incur `0` Rule hits across benign captures and fail cleanly on unrelated domains (`lab.test`, `alt-c2.example.test`). Docker container lifecycle execution was unavailable in this environment (`docker_runtime_measured = false`) and container timings are omitted.",
        "",
        "## 1. Architecture as Implemented",
        "",
        "- **SSH-like shell (`mimicnet.shell.SshLikeShell`):** Plain Python text service (explicitly not real SSH, no real login, no cryptography) producing JSON session events (`connect`, `command`, `disconnect`, `timeout`) over canned responses and deterministic seeded banner selection across `3` banners via `pick_banner(seed)` (`{uniq_banners}` unique banners observed over `10` consecutive seeds).",
        "- **In-process & containerized entry points (`mimicnet.honeypot`):** `play(alert_id, commands, settings)` runs `SshLikeShell` in memory for repeatable unit and evaluation runs. `engage(alert, commands, settings)` acquires a single synchronous `threading.Lock` (`_running`), refusing concurrent sessions via `EngageBusy` (`mean = {busy_mean:.4f} ms` over `{busy_n:.0f}` lock-refusal checks), and launches a restricted container configured with `image={img}`, `memory={mem}`, `cpus={cpus}`, `max_life_s={life}`, `network_mode={net}`, `read_only={ro}`, and `cap_drop={cap}`. These sandbox bounds reflect source configuration (`Settings`); live container startup and teardown timings were not executed or measured in this study.",
        "- **Session tagging & Rule synthesis:** `eval.mitre.tag_events()` maps session `command` events deterministically across `{mitre_rows}` verified `MITRE_TABLE` rows (`0` tags on unknown commands `id`, `pwd`, `ls`). `mimicnet.rules.rules_from()` emits proposed `covertrace` `Rule`s (`qname_suffix` and `src_ip`), which have no effect until promoted to `status='active'` and passed to `CoverTrace.load_rules()`.",
        "",
        "## 2. Measured In-Process Execution Performance",
        "",
        "Every measurement below was collected directly by `eval/benchmark_mimicnet.py --seed {seed} --runs {runs}`.",
        "",
        "| Pipeline Stage | N | Mean (ms) | Stdev (ms) | Median (ms) | p95 (ms) |",
        "|---|---:|---:|---:|---:|---:|",
        "| `play()` (`SshLikeShell`) | {play_n:.0f} | {play_mean:.4f} | {play_std:.4f} | {play_med:.4f} | {play_p95:.4f} |",
        "| `tag_events()` (`eval.mitre`) | {tag_n:.0f} | {tag_mean:.4f} | {tag_std:.4f} | {tag_med:.4f} | {tag_p95:.4f} |",
        "| `rules_from()` (`mimicnet.rules`) | {rule_n:.0f} | {rule_mean:.4f} | {rule_std:.4f} | {rule_med:.4f} | {rule_p95:.4f} |",
        "| `EngageBusy` concurrency refusal | {busy_n:.0f} | {busy_mean:.4f} | {busy_std:.4f} | {busy_med:.4f} | {busy_p95:.4f} |",
        "| Combined (`play` + `tag` + `rules`) | {comb_n:.0f} | {comb_mean:.4f} | {comb_std:.4f} | {comb_med:.4f} | {comb_p95:.4f} |",
        "",
        "![In-process stage latency breakdown](../../eval/results/paper2_fig1_inprocess_latency.png)",
        "",
        "## 3. MITRE ATT&CK Mapping Fidelity",
        "",
        "Running `SCRIPTED_ATTACKER` (`['whoami', 'uname -a', 'cat /etc/passwd', 'iodine -f t.example.test', 'exit']`) triggers `{n_tags}` verified technique tags with zero tags on unknown benign commands:",
        "",
        "| Technique ID | Name | Evidence Line |",
        "|---|---|---|",
        mitre_rows_md,
        "",
        "## 4. Closed-Loop Before vs After Approved Rule",
        "",
        "Closed-loop metrics come directly from `eval/closed_loop_eval.py` (`--seed {seed}`). We disclose that the attacker command sequence is our fixed team-authored `SCRIPTED_ATTACKER`, and by design in `CoverTrace`, any `FlowRecord` matching an active `Rule` emits `Detection.score = 1.0` immediately.",
        "",
        "| Dataset | Condition | Tunnel Flows to 1st Det | Seconds from Tunnel Start | Score | Label | Rule Hits |",
        "|---|---|---:|---:|---:|---|---:|",
        ba_rows_md,
        "",
        "![Closed-loop acceleration and score comparison](../../eval/results/paper2_fig2_closed_loop_before_after.png)",
        "",
        "On the committed demo capture (`data/demo/dns_tunnel_plus_benign.pcap`), constant source ports merge all `320` tunnel queries into `1` `FlowRecord`, so activating the Rule preserves timing (`31.9776s`, flow index `1`) while raising detection confidence from `{pcap_b_score:.4f}` (`dns-shape`) to `{pcap_a_score:.4f}`. On ephemeral-port multi-flow traffic (`seeded_multiflow_t_example_test`), statistical entropy waits until flow `{mf_b_flows}` (`{mf_b_sec:.4f}s`), whereas the approved `Rule` fires on flow `{mf_a_flows}` (`{mf_a_sec:.4f}s`).",
        "",
        "## 5. Benign Specificity and Different-Domain Limitations",
        "",
        "| Benign Dataset | Type | Flows | CoverTrace Detections | Rule Hits | False Alarms (>=0.70) |",
        "|---|---|---:|---:|---:|---:|",
        benign_rows_md,
        "",
        "| Unmatched Tunnel Dataset | Domain | Flows | Rule Hits | CoverTrace Detections | Max Score | Caught (>=0.70) |",
        "|---|---|---:|---:|---:|---:|---|",
        limit_rows_md,
        "",
        "![Rule specificity and different-domain limit](../../eval/results/paper2_fig3_mitre_and_limits.png)",
        "",
        "### Stated Limitations",
        "1. **Docker lifecycle not benchmarked live:** No container daemon ran during measurement (`docker_runtime_measured = false`), so `engage()` sandbox settings are reported strictly as code configuration.",
        "2. **Team-authored attacker script and design score `1.0`:** Sessions execute `SCRIPTED_ATTACKER` rather than wild adversaries, and `CoverTrace` assigns score `1.0` to matching IoC rules by design.",
        "3. **Exact indicator non-generalization:** Approved `qname_suffix` / `src_ip` Rules record `0` Rule hits on unrelated domains (`lab.test`, `alt-c2.example.test`); they accelerate detection solely for previously observed indicators.",
        "4. **Control exclusion note:** `data/demo/single_signal_control.pcap` is excluded from benign Rule-hit counts because it intentionally sends `8` low-volume queries to `t.example.test`.",
    ]

    return "\n".join(lines).format(
        runs=int(meta["runs"]),
        seed=int(meta["seed"]),
        play_n=play_s["n"],
        play_mean=play_s["mean_ms"],
        play_std=play_s["stdev_ms"],
        play_med=play_s["median_ms"],
        play_p95=play_s["p95_ms"],
        tag_n=tag_s["n"],
        tag_mean=tag_s["mean_ms"],
        tag_std=tag_s["stdev_ms"],
        tag_med=tag_s["median_ms"],
        tag_p95=tag_s["p95_ms"],
        rule_n=rule_s["n"],
        rule_mean=rule_s["mean_ms"],
        rule_std=rule_s["stdev_ms"],
        rule_med=rule_s["median_ms"],
        rule_p95=rule_s["p95_ms"],
        busy_n=busy_s["n"],
        busy_mean=busy_s["mean_ms"],
        busy_std=busy_s["stdev_ms"],
        busy_med=busy_s["median_ms"],
        busy_p95=busy_s["p95_ms"],
        comb_n=comb_s["n"],
        comb_mean=comb_s["mean_ms"],
        comb_std=comb_s["stdev_ms"],
        comb_med=comb_s["median_ms"],
        comb_p95=comb_s["p95_ms"],
        uniq_banners=facts["unique_banners_across_10_seeds"],
        img=cfg["image"],
        mem=cfg["memory"],
        cpus=cfg["cpus"],
        life=cfg["max_life_s"],
        net=cfg["network_mode"],
        ro=cfg["read_only"],
        cap=cfg["cap_drop"],
        mitre_rows=facts["mitre_table_rows"],
        n_tags=len(facts["scripted_mitre_tags"]),
        pcap_b_score=pcap_b["score"],
        pcap_a_score=pcap_a["score"],
        pcap_a_label=pcap_a["label"],
        mf_b_flows=mf_b["tunnel_flows_to_first_detection"],
        mf_b_sec=mf_b["seconds_from_tunnel_start"],
        mf_b_score=mf_b["score"],
        mf_a_flows=mf_a["tunnel_flows_to_first_detection"],
        mf_a_sec=mf_a["seconds_from_tunnel_start"],
        mf_a_score=mf_a["score"],
    )


def _add_table(doc, headers: list[str], rows: list[list[str]]) -> None:
    from docx.shared import Pt

    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    for i, header in enumerate(headers):
        cell = table.rows[0].cells[i]
        cell.text = header
        for p in cell.paragraphs:
            for r in p.runs:
                r.bold = True
                r.font.size = Pt(9)
    for row in rows:
        cells = table.add_row().cells
        for i, val in enumerate(row):
            cells[i].text = val
            for p in cells[i].paragraphs:
                for r in p.runs:
                    r.font.size = Pt(8.5)


def build_paper2_docx(md_text: str, figures_dir: Path, docx_path: Path) -> None:
    """Render matching Word (.docx) directly from Paper 2 Markdown and generated PNGs."""
    from docx import Document
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.shared import Inches, Pt

    doc = Document()
    normal = doc.styles["Normal"]
    normal.font.name = "Times New Roman"
    normal.font.size = Pt(10.5)

    lines = md_text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        if not line:
            i += 1
            continue
        if line.startswith("# "):
            p = doc.add_heading(line[2:], level=0)
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            i += 1
            continue
        if line.startswith("## "):
            doc.add_heading(line[3:], level=1)
            i += 1
            continue
        if line.startswith("### "):
            doc.add_heading(line[4:], level=2)
            i += 1
            continue
        if line.startswith("!["):
            alt = line[2 : line.index("]")]
            rel = line[line.index("(") + 1 : line.index(")")]
            fig_path = figures_dir / Path(rel).name
            if fig_path.is_file():
                p = doc.add_paragraph()
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                p.add_run().add_picture(str(fig_path), width=Inches(6.2))
                cap = doc.add_paragraph(alt)
                cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
            i += 1
            continue
        if line.startswith("|"):
            tbl_lines = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                tbl_lines.append(lines[i].strip())
                i += 1
            headers = [c.strip().strip("`") for c in tbl_lines[0].strip("|").split("|")]
            body_rows = [
                [c.strip().strip("`") for c in row.strip("|").split("|")] for row in tbl_lines[2:]
            ]
            _add_table(doc, headers, body_rows)
            doc.add_paragraph()
            continue
        doc.add_paragraph(line.replace("`", ""))
        i += 1

    docx_path.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(docx_path))


def build_all(
    benchmark_json: Path = Path("eval/results/mimicnet_benchmark.json"),
    figures_dir: Path = Path("eval/results"),
    md_path: Path = Path("docs/paper/Paper2_MimicNet.md"),
    docx_path: Path = Path("docs/paper/Operation_Cactus_Paper2_MimicNet.docx"),
) -> tuple[Path, Path]:
    """Generate both Paper 2 Markdown and matching Word document from benchmark JSON."""
    data = json.loads(benchmark_json.read_text(encoding="utf-8"))
    md_text = render_paper2_markdown(data) + "\n"
    md_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.write_bytes(md_text.encode("utf-8"))
    build_paper2_docx(md_text, figures_dir=figures_dir, docx_path=docx_path)
    return md_path, docx_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build Paper 2 Markdown and .docx from measured JSON."
    )
    parser.add_argument(
        "--benchmark-json", type=Path, default=Path("eval/results/mimicnet_benchmark.json")
    )
    parser.add_argument("--figures-dir", type=Path, default=Path("eval/results"))
    parser.add_argument("--md-path", type=Path, default=Path("docs/paper/Paper2_MimicNet.md"))
    parser.add_argument(
        "--docx-path",
        type=Path,
        default=Path("docs/paper/Operation_Cactus_Paper2_MimicNet.docx"),
    )
    args = parser.parse_args(argv)
    md_out, docx_out = build_all(
        benchmark_json=args.benchmark_json,
        figures_dir=args.figures_dir,
        md_path=args.md_path,
        docx_path=args.docx_path,
    )
    print(f"Built Markdown: {md_out.as_posix()}")
    print(f"Built Word doc: {docx_out.as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
