"""Content verification tests for the evaluation report chapter (ticket #91)."""

from __future__ import annotations

import re
from pathlib import Path

RESULTS_DIR = Path(__file__).resolve().parent / "results"
CHAPTER_PATH = RESULTS_DIR / "evaluation_chapter.md"


def test_evaluation_chapter_links_existing_artifacts():
    text = CHAPTER_PATH.read_text(encoding="utf-8")
    links = re.findall(r"\]\(([^)]+)\)", text)
    assert links
    for target in links:
        assert (RESULTS_DIR / target).is_file(), f"Missing referenced artifact: {target}"


def test_evaluation_chapter_separates_crafted_real_and_isolates_paper1_numbers():
    lines = CHAPTER_PATH.read_text(encoding="utf-8").splitlines()
    text = "\n".join(lines)

    # Crafted and real results stay in separate sections/tables
    assert "Table 5.1 — Crafted Held-Out Captures" in text
    assert "Table 5.2 — Real Tool-Generated Captures" in text
    assert "Table 5.6 — Retrained Paper 1 Baseline on Crafted Held-Out Captures" in text
    assert "Table 5.7 — Retrained Paper 1 Baseline on Real Captures" in text

    # Paper 1's own synthetic numbers appear only in the isolated prose sentence, never in table rows
    assert "96.0%" in text
    assert "0.970" in text
    assert "synthetic, from the paper" in text.lower()
    table_rows = [line for line in lines if line.startswith("|")]
    assert table_rows
    assert all("96.0%" not in row and "0.970" not in row for row in table_rows)

    # Every metric table row containing a ratio also prints its raw (x/y) count
    for row in table_rows:
        if any(
            token in row for token in ("1.0000 (", "0.5000 (", "0.6667 (", "0.3333 (", "0.0000 (")
        ):
            assert re.search(r"\(\d+/\d+\)", row), f"Missing raw count in row: {row}"


def test_evaluation_chapter_states_required_limitations_and_disclosures():
    text = CHAPTER_PATH.read_text(encoding="utf-8").lower()
    assert "demo step 7" in text
    assert "never reported as an evaluation number" in text
    assert "cic-bell-dns-exf-2021" in text
    assert "few captures" in text
    assert "replay only" in text
    assert "scripted_attacker" in text
    assert "score `1.0`" in text
    assert "by design" in text
    assert "different domain" in text
