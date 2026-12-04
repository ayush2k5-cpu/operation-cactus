# Chapter 5 — Evaluation

Every quantitative claim below traces to a seeded script in `eval/` (`--seed 42`) and a committed artifact in `eval/results/`. Crafted lab results and real tool-generated results sit in separate tables, every rate prints its raw numerator and denominator, and Console Demo step 7 (`Threshold compare`) is kept outside all evaluation tables.

> **Prior Paper 1 Benchmark (outside all engine and baseline tables):**
> Synthetic, from the paper: Paper 1's fused 8-feature logistic regression benchmark reported 96.0% accuracy and 0.970 AUC on 1,000 synthetic records; those synthetic figures are prior baseline context only and are never combined with engine or lab capture tables. ([paper1_synthetic_sentence.txt](paper1_synthetic_sentence.txt))

---

## 5.1 Datasets, Ground Truth, and Consent

- **Crafted captures (synthetic, seed 42):** `data/eval/benign_dns.pcap` and `data/eval/tunnel_dns.pcap` form the capture-disjoint tuning split (`2` captures); `data/demo/dns_tunnel_plus_benign.pcap`, `data/demo/hard_benign_dns.pcap`, and `data/demo/single_signal_control.pcap` form the capture-disjoint held-out set (`3` unique captures after SHA-256 deduplication against `data/eval/hard_benign_dns.pcap`). Ground truth is loaded per `(src_ip, dst_ip)` `Entity` from `.labels` files (`eval/labels.py`).
- **Real lab-generated captures (`data/test/`):** Contains two labelled captures with parseable DNS queries: `data/test/benign_dns_generated.pcap` (`125` flows, `1` benign `Entity`) and `data/test/tunnel_dns_tool.pcap` (`dnscat2` on `lab.test`, `1` merged flow, `1` tunnel `Entity`).
- **Excluded public dataset:** `CIC-Bell-DNS-EXF-2021` is excluded from all detector and baseline metrics because `ReplaySource` currently extracts empty `dns_queries` lists from its packets.
- **Consent and ethics:** Typed consent lines for all four team members (`2026-11-14`) live in `docs/report/ConsentRecord.md` and are checked by `eval/test_consent.py`. The per-capture log in that record has one entry (`2026-11-28`). It names no capture file, so the report must not claim per-capture consent for every capture. MITRE ATT&CK technique IDs in `eval/mitre.py` carry verification dates (`2026-11-14`) against `attack.mitre.org`.

---

## 5.2 Gate vs Single-Detector Comparison (`#88`)

- **Command & outputs:** `python -m eval.gate_comparison --seed 42` -> [gate_comparison_summary.md](gate_comparison_summary.md), [gate_crafted_comparison.csv](gate_crafted_comparison.csv), [gate_real_comparison.csv](gate_real_comparison.csv), [gate_equal_hits_crafted.csv](gate_equal_hits_crafted.csv), [gate_equal_hits_real.csv](gate_equal_hits_real.csv), and ROC plots [roc_covertrace.svg](roc_covertrace.svg), [roc_flowsight.svg](roc_flowsight.svg), [roc_gate.svg](roc_gate.svg). Baseline v1 crafted runner metrics are also archived in [crafted_results.csv](crafted_results.csv).
- **Tuned threshold:** Selected strictly on the crafted tuning set (`threshold = 0.70`).

### Table 5.1 — Crafted Held-Out Captures (`#88`, Synthetic)

> **Crafted caveat:** the crafted control favours the `Gate` by design (`single_signal_control.pcap` triggers `FlowSight` or a single signal without full dual-signal corroboration).

| Target | Threshold | Hits | Misses | False Alarms | True Negatives | Precision | Recall | F1 | FAR | Crafted AUC |
|---|---:|---:|---:|---:|---:|---|---|---|---|---:|
| covertrace | 0.70 | 1 | 0 | 0 | 3 | 1.0000 (1/1) | 1.0000 (1/1) | 1.0000 (2/2) | 0.0000 (0/3) | 1.0000 |
| flowsight | 0.70 | 1 | 0 | 1 | 2 | 0.5000 (1/2) | 1.0000 (1/1) | 0.6667 (2/3) | 0.3333 (1/3) | 0.8333 |
| gate | 0.70 | 1 | 0 | 0 | 3 | 1.0000 (1/1) | 1.0000 (1/1) | 1.0000 (2/2) | 0.0000 (0/3) | 1.0000 |

Equal-hit comparison (`Hits = 1` on crafted held-out): `covertrace` reaches `0` false alarms (`0/3` FAR at `0.90`), `gate` reaches `0` false alarms (`0/3` FAR at `0.70`), and `flowsight` incurs `1` false alarm (`1/3` FAR at `0.70`).

### Table 5.2 — Real Tool-Generated Captures (`#88`, `data/test/`)

| Target | Threshold | Hits | Misses | False Alarms | True Negatives | Precision | Recall | F1 | FAR |
|---|---:|---:|---:|---:|---:|---|---|---|---|
| covertrace | 0.70 | 0 | 1 | 0 | 1 | n/a (0/0) | 0.0000 (0/1) | 0.0000 (0/1) | 0.0000 (0/1) |
| flowsight | 0.70 | 1 | 0 | 1 | 0 | 0.5000 (1/2) | 1.0000 (1/1) | 0.6667 (2/3) | 1.0000 (1/1) |
| gate | 0.70 | 0 | 1 | 0 | 1 | n/a (0/0) | 0.0000 (0/1) | 0.0000 (0/1) | 0.0000 (0/1) |

Equal-hit comparison (`Hits = 1` on `data/test/`): `covertrace` reaches `0` false alarms (`0/1` FAR at `0.50`), `gate` reaches `0` false alarms (`0/1` FAR at `0.50`), and `flowsight` reaches `0` false alarms (`0/1` FAR at `0.80`).

- **Limitations beside `#88` results:** Only `1` tunnel (`dnscat2`) and `1` benign real capture exist in `data/test/`; `CIC-Bell-DNS-EXF-2021` is excluded (`ReplaySource` empty `dns_queries`). At the tuned `0.70` cutoff, `dnscat2` scores below threshold on `CoverTrace` (`0.5445`), causing both `CoverTrace` and the `Gate` to record `0/1` hits at `0.70` until swept down to `0.50`. Evaluation is offline replay only.

---

## 5.3 Fixed 3.5-Bit Limit vs Learned `Baseline` (`#89`)

- **Command & outputs:** `python -m eval.threshold_comparison --seed 42` -> [threshold_comparison_summary.md](threshold_comparison_summary.md), [threshold_crafted_comparison.csv](threshold_crafted_comparison.csv), [threshold_cdn_stress_comparison.csv](threshold_cdn_stress_comparison.csv), [threshold_real_comparison.csv](threshold_real_comparison.csv), [threshold_equal_hits_crafted.csv](threshold_equal_hits_crafted.csv), [threshold_equal_hits_cdn_stress.csv](threshold_equal_hits_cdn_stress.csv), [threshold_equal_hits_real.csv](threshold_equal_hits_real.csv).
- **Demo exclusion guard:** Demo step 7 (`Threshold compare` in Console: two baselines and two cutoffs) is kept strictly apart and never reported as an evaluation number.

### Table 5.3 — Committed Crafted Captures at `score_cut = 0.70` (`#89`)

| Mode | Baseline bits (min..max) | Hits | Misses | FA | TN | Entropy Hits | Entropy FA | Precision | Recall | FAR |
|---|---|---:|---:|---:|---:|---:|---:|---|---|---|
| fixed | 3.500..3.500 | 1 | 1 | 0 | 4 | 1 | 0 | 1.0000 (1/1) | 0.5000 (1/2) | 0.0000 (0/4) |
| learned | 3.500..5.801 | 1 | 1 | 0 | 4 | 0 | 0 | 1.0000 (1/1) | 0.5000 (1/2) | 0.0000 (0/4) |

Equal-hit comparison (`Hits = 1`): both modes achieve `0.0000 (0/4)` FAR at `score_cut = 0.90`.

### Table 5.4 — Seeded CDN-Style Benign Stress at `score_cut = 0.70` (`#89`, Synthetic, `seed=42`)

| Mode | Baseline bits (min..max) | Hits | Misses | FA | TN | Entropy Hits | Entropy FA | Precision | Recall | FAR |
|---|---|---:|---:|---:|---:|---:|---:|---|---|---|
| fixed | 3.500..3.500 | 1 | 0 | 1 | 6 | 1 | 1 | 0.5000 (1/2) | 1.0000 (1/1) | 0.1429 (1/7) |
| learned | 3.500..6.306 | 1 | 0 | 0 | 7 | 0 | 0 | 1.0000 (1/1) | 1.0000 (1/1) | 0.0000 (0/7) |

### Table 5.5 — Committed Real Captures at `score_cut = 0.70` (`#89`, `data/test/`)

| Mode | Baseline bits (min..max) | Hits | Misses | FA | TN | Entropy Hits | Entropy FA | Precision | Recall | FAR |
|---|---|---:|---:|---:|---:|---:|---:|---|---|---|
| fixed | 3.500..3.500 | 0 | 1 | 0 | 1 | 0 | 0 | n/a (0/0) | 0.0000 (0/1) | 0.0000 (0/1) |
| learned | 3.500..3.962 | 0 | 1 | 0 | 1 | 0 | 0 | n/a (0/0) | 0.0000 (0/1) | 0.0000 (0/1) |

Equal-hit comparison on `data/test/` (`Hits = 1` at `score_cut = 0.50`): `fixed` achieves `0.0000 (0/1)` FAR using `dns-high-entropy`, whereas `learned` (`3.500..3.962`) suppresses `dns-high-entropy` (`Entropy Hits = 0`) and matches `Hits = 1` with `0.0000 (0/1)` FAR via `dns-shape`.

- **Limitations beside `#89` results:** Committed `data/eval/hard_benign_dns.pcap` keeps window entropy below `3.5` once allowlisted suffixes (`.local`, `.arpa`, `cloudfront.net`) and normal queries are included, so both `fixed` and `learned` record `0` false alarms on it; equal-hit CDN false-alarm reduction (`1/7` down to `0/7`) is demonstrated on the seeded synthetic CDN stress stream. Isolated per-file tunnel replays remain cold (`< 50` labels) at `3.5` bits unless warmed sequentially on benign traffic, and high benign variance can lift `learned` above `dns-high-entropy` (`3.962` on real, `5.801`–`6.306` on crafted), shifting tunnel detection onto `dns-shape`.

---

## 5.4 Retrained Paper 1 Fused 8-Feature Baseline (`#87`)

- **Command & outputs:** `python -m eval.paper1_baseline --seed 42` -> [paper1_baseline_summary.md](paper1_baseline_summary.md), [paper1_baseline_crafted.csv](paper1_baseline_crafted.csv), [paper1_baseline_real.csv](paper1_baseline_real.csv), [paper1_synthetic_sentence.txt](paper1_synthetic_sentence.txt).
- **Split discipline:** Crafted training (`data/eval/benign_dns.pcap`, `data/eval/tunnel_dns.pcap`) and crafted testing (`data/demo/*`) share zero captures. Because `data/test/` holds only `1` benign and `1` tunnel capture (`CIC-Bell-DNS-EXF-2021` excluded), real evaluation reuses the capture-disjoint crafted training split so training and testing never overlap.

### Table 5.6 — Retrained Paper 1 Baseline on Crafted Held-Out Captures (`#87`, Synthetic)

| Threshold | Hits | Misses | FA | TN | Precision | Recall | F1 | FAR | ROC AUC |
|---:|---:|---:|---:|---:|---|---|---|---|---:|
| 0.50 | 1 | 0 | 1 | 2 | 0.5000 (1/2) | 1.0000 (1/1) | 0.6667 (2/3) | 0.3333 (1/3) | 1.0000 |
| 0.70 | 1 | 0 | 1 | 2 | 0.5000 (1/2) | 1.0000 (1/1) | 0.6667 (2/3) | 0.3333 (1/3) | 1.0000 |

### Table 5.7 — Retrained Paper 1 Baseline on Real Captures (`#87`, `data/test/`)

| Threshold | Hits | Misses | FA | TN | Precision | Recall | F1 | FAR | ROC AUC |
|---:|---:|---:|---:|---:|---|---|---|---|---:|
| 0.50 | 1 | 0 | 0 | 1 | 1.0000 (1/1) | 1.0000 (1/1) | 1.0000 (2/2) | 0.0000 (0/1) | 1.0000 |
| 0.70 | 1 | 0 | 0 | 1 | 1.0000 (1/1) | 1.0000 (1/1) | 1.0000 (2/2) | 0.0000 (0/1) | 1.0000 |

- **Limitations beside `#87` results:** On crafted held-out data, the retrained fused model produces a false alarm on `data/demo/hard_benign_dns.pcap` (`P(tunnel) = 0.8152`). `http_header_anomaly_score` stays `0.0` on DNS-only pcaps, `data/test/` cannot form a two-class within-real split on `2` files, and sample counts remain `n = 4` entities (crafted held-out) and `n = 2` entities (real).

---

## 5.5 Closed Loop Before and After an Approved `Rule` (`#90`)

- **Command & outputs:** `python -m eval.closed_loop_eval --seed 42` -> [closed_loop_summary.md](closed_loop_summary.md), [closed_loop_before_after.csv](closed_loop_before_after.csv), [closed_loop_benign_check.csv](closed_loop_benign_check.csv), [closed_loop_different_domain_limit.csv](closed_loop_different_domain_limit.csv).
- **Required disclosures:** The honeypot session runs our fixed team-authored `SCRIPTED_ATTACKER` commands against MimicNet's in-process SSH-like shell (no real attacker traffic). By design in `CoverTrace`, a matching active `Rule` yields score `1.0` immediately upon evaluating the matching `FlowRecord`.

### Table 5.8 — Before vs After Approved `Rule` (`#90`, Synthetic / Seeded)

| Dataset | Type | Condition | Tunnel Flows to 1st Det | Pcap Flows | Seconds (from tunnel start) | Score | Label | Rule Hits |
|---|---|---|---:|---:|---:|---:|---|---:|
| `data/demo/dns_tunnel_plus_benign.pcap` | crafted_pcap | without_rule | 1 | 2 | 31.9776 | 0.9437 | dns-shape | 0 |
| `data/demo/dns_tunnel_plus_benign.pcap` | crafted_pcap | with_approved_rule | 1 | 2 | 31.9776 | 1.0000 | rule:rule-session-seed-42-suffix | 1 |
| `seeded_multiflow_t_example_test` | crafted_multiflow | without_rule | 20 | 20 | 9.5000 | 0.7164 | dns-high-entropy | 0 |
| `seeded_multiflow_t_example_test` | crafted_multiflow | with_approved_rule | 1 | 1 | 0.0000 | 1.0000 | rule:rule-session-seed-42-suffix | 1 |

### Table 5.9 — Benign Zero-Hit Validation (`#90`)

| Dataset | Type | Flows | CoverTrace Detections | Rule Hits | False Alarms (>=0.70) |
|---|---|---:|---:|---:|---:|
| `data/demo/hard_benign_dns.pcap` | crafted | 1 | 0 | 0 | 0 |
| `data/eval/benign_dns.pcap` | crafted | 1 | 0 | 0 | 0 |
| `data/test/benign_dns_generated.pcap` | real | 125 | 0 | 0 | 0 |

### Table 5.10 — Different-Domain Limit (`#90`)

| Dataset | Type | Domain | Flows | Rule Hits | CoverTrace Detections | Max Score | Caught (>=0.70) |
|---|---|---|---:|---:|---:|---:|---|
| `data/test/tunnel_dns_tool.pcap` | real | lab.test | 1 | 0 | 1 | 0.5445 | no |
| `seeded_different_domain_tunnel` | crafted_multiflow | alt-c2.example.test | 10 | 0 | 0 | 0.0000 | no |

- **Limitations beside `#90` results:** Approved IoC `Rule`s match only `qname_suffix = t.example.test` or `src_ip = 192.0.2.50` and do not catch a tunnel on a different domain (`lab.test` or `alt-c2.example.test`). In `data/demo/dns_tunnel_plus_benign.pcap`, constant source ports merge all `320` tunnel queries into `1` `FlowRecord`, so before vs after raises `score` (`0.9437 -> 1.0000`) at identical timestamps (`31.9776s`); multi-flow acceleration (`20 -> 1` flows, `9.5000s -> 0.0000s`) requires ephemeral-port flows. `data/demo/single_signal_control.pcap` is excluded from Table 5.9 because that synthetic Gate control intentionally sends `8` queries to `t.example.test`.

---

## 5.6 Overall Limitations and Proposed Document Updates for Lead

### Consolidated Limitations
- **Small lab datasets (`few captures`):** Real DNS evidence rests on `1` benign and `1` `dnscat2` capture (`CIC-Bell-DNS-EXF-2021` excluded); results may not generalize to production networks.
- **Replay only (`no live capture`):** All detectors and the `Gate` ran strictly offline via `ReplaySource`; C + libpcap live capture (ADR 0001) is not built.
- **Headline demo on a clean machine:** Remains `Designed` / unverified in this chapter unless tested independently by the demo script ticket.

### Proposed `docs/report/ReportOutline.md` Section 5 & `docs/Ledger.md` Updates (For Ayush)

| Capability / Report Row | Proposed State | Evidence / Output File |
|---|---|---|
| Gate vs individual detectors (`#88`) | **Working** (`crafted` + `data/test` real) | PR #173; [gate_comparison_summary.md](gate_comparison_summary.md) |
| Fixed vs adaptive `Baseline` (`#89`) | **Partial** (`0` FA both modes on `hard_benign`; CDN benefit shown on seeded stress; `dns-shape` masking noted) | PR #174; [threshold_comparison_summary.md](threshold_comparison_summary.md) |
| Retrained Paper 1 baseline (`#87`) | **Partial** (runs end to end; only `4` crafted and `2` real entities, trained on crafted captures; HTTP anomaly `0.0` on DNS pcaps) | PR #176; [paper1_baseline_summary.md](paper1_baseline_summary.md), [paper1_baseline_real.csv](paper1_baseline_real.csv) |
| Closed-loop `Rule` measurement (`#90`) | **Working** (in-process `SCRIPTED_ATTACKER`; different-domain limit shown) | PR #175; [closed_loop_summary.md](closed_loop_summary.md) |
| MITRE keyword table (`#86`) | **Working** (table correctness, verified `2026-11-14`) | `eval/mitre.py`, `eval/test_mitre.py` |
| Consent record (`#83`) | **Working** | `docs/report/ConsentRecord.md`, `eval/test_consent.py` |
| Headline one-command demo (`ReportOutline.md` row 5) | **Designed** (not verified in `#91`) | Leave `Designed` until clean-machine run |

---

## 5.7 FlowSight Classifier (`#55`, `#56`): Built, Off by Default

- **What was built:** a logistic regression on the four `FlowSight` window features, trained by `eval/train_flowsight.py` with a split by capture on `CIC-Bell-DNS-EXF-2021` plus the two `data/test/` captures. Metrics are in `eval/results/flowsight_real_metrics.json`.
- **Held-out result:** `53802/53802` tunnel windows and `0/24285` false alarms. This is not a detection rate. The tunnel traffic is throttled (`500 ms`) and the benign traffic is scripted and bursty, so timing and burst share alone separate the two (burst share weight `-5.23`).
- **Why it is off:** the model misses the `dnscat2` capture and flags slow or large-packet benign test traffic. The engine runs the rule-based scorer unless `model_path` is set. No table in this chapter uses the classifier.
- **State:** `FlowSight` stays **Partial**. A usable classifier needs more tunnel tools and human-paced benign traffic.
