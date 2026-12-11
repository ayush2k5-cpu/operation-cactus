# Gate vs. Single-Detector Evaluation Summary (#88)

- **Seed:** `42`
- **Gate bars used for the tables (configured, ADR 0003 addendum):** CoverTrace `0.70`, FlowSight `0.60`
- **Single bar the tuning sweep would pick (sweep and ROC files only):** `0.70`
- **Tuning Set (2 captures):** `data/demo/dns_tunnel_plus_benign.pcap`, `data/demo/single_signal_control.pcap`

## 1. Crafted Held-Out Results (Synthetic, Includes Hard Benign)

> **Note:** the crafted control favours the gate by design.

- **Held-out captures:** `data/demo/hard_benign_dns.pcap`

| Target | Threshold | Hits | Misses | False Alarms | True Negatives | Precision | Recall | F1 | FAR | Crafted AUC |
|---|---|---|---|---|---|---|---|---|---|---|
| covertrace | 0.70 | 0 | 0 | 0 | 1 | n/a (0/0) | n/a (0/0) | n/a (0/0) | 0.0000 (0/1) | n/a |
| flowsight | 0.60 | 0 | 0 | 1 | 0 | 0.0000 (0/1) | n/a (0/0) | 0.0000 (0/1) | 1.0000 (1/1) | n/a |
| gate | 0.70 | 0 | 0 | 0 | 1 | n/a (0/0) | n/a (0/0) | n/a (0/0) | 0.0000 (0/1) | n/a |

### Crafted Equal-Hits False Alarm Comparison

| Target Hits | Detector / Gate | Threshold | False Alarms | True Negatives | FAR |
|---|---|---|---|---|---|
| 0 | covertrace | 1.00 | 0 | 1 | 0.0000 (0/1) |
| 0 | flowsight | 1.00 | 0 | 1 | 0.0000 (0/1) |
| 0 | gate | 1.00 | 0 | 1 | 0.0000 (0/1) |

## 2. Real Tool-Generated Results (`data/test/`)

- **Captures:** `data/test/benign_dns_generated.pcap`, `data/test/benign_fresh2_chains.pcap`, `data/test/benign_fresh2_slugs.pcap`, `data/test/benign_fresh_hexmix.pcap`, `data/test/benign_fresh_longnames.pcap`, `data/test/benign_hard_bursts.pcap`, `data/test/benign_hard_cdn.pcap`, `data/test/benign_hard_hexnames.pcap`, `data/test/benign_hard_hexonly.pcap`, `data/test/benign_hard_local_arpa.pcap`, `data/test/dnscat_fast_1.pcap`, `data/test/dnscat_fast_2.pcap`, `data/test/dnscat_fresh2_fast.pcap`, `data/test/dnscat_fresh_fast.pcap`, `data/test/dnscat_ramp_1.pcap`, `data/test/dnscat_slow_1.pcap`, `data/test/dnscat_slow_2.pcap`, `data/test/iodine_fast_1.pcap`, `data/test/iodine_fast_2.pcap`, `data/test/iodine_fresh2_fast.pcap`, `data/test/iodine_fresh_fast.pcap`, `data/test/iodine_ramp_1.pcap`, `data/test/iodine_slow_1.pcap`, `data/test/iodine_slow_2.pcap`, `data/test/tunnel_dns_tool.pcap`
- **Note:** All `data/test/` captures, tune and test sets together (not a clean test; see `data/MANIFEST.md` for the split). `CIC-Bell-DNS-EXF-2021` is excluded because `ReplaySource` drops its raw UDP/53 queries. Evaluated at the configured Gate bars.

| Target | Threshold | Hits | Misses | False Alarms | True Negatives | Precision | Recall | F1 | FAR |
|---|---|---|---|---|---|---|---|---|---|
| covertrace | 0.70 | 12 | 3 | 0 | 10 | 1.0000 (12/12) | 0.8000 (12/15) | 0.8889 (24/27) | 0.0000 (0/10) |
| flowsight | 0.60 | 13 | 2 | 10 | 0 | 0.5652 (13/23) | 0.8667 (13/15) | 0.6842 (26/38) | 1.0000 (10/10) |
| gate | 0.70 | 12 | 3 | 0 | 10 | 1.0000 (12/12) | 0.8000 (12/15) | 0.8889 (24/27) | 0.0000 (0/10) |

### Real Equal-Hits False Alarm Comparison

| Target Hits | Detector / Gate | Threshold | False Alarms | True Negatives | FAR |
|---|---|---|---|---|---|
| 13 | covertrace | not reached | n/a | n/a | n/a |
| 13 | flowsight | 0.60 | 10 | 0 | 1.0000 (10/10) |
| 13 | gate | not reached | n/a | n/a | n/a |
| 12 | covertrace | 0.90 | 0 | 10 | 0.0000 (0/10) |
| 12 | flowsight | not reached | n/a | n/a | n/a |
| 12 | gate | 0.60 | 0 | 10 | 0.0000 (0/10) |
| 6 | covertrace | 1.00 | 0 | 10 | 0.0000 (0/10) |
| 6 | flowsight | not reached | n/a | n/a | n/a |
| 6 | gate | not reached | n/a | n/a | n/a |
| 2 | covertrace | not reached | n/a | n/a | n/a |
| 2 | flowsight | 0.80 | 9 | 1 | 0.9000 (9/10) |
| 2 | gate | 0.80 | 0 | 10 | 0.0000 (0/10) |
| 0 | covertrace | not reached | n/a | n/a | n/a |
| 0 | flowsight | 1.00 | 7 | 3 | 0.7000 (7/10) |
| 0 | gate | 1.00 | 0 | 10 | 0.0000 (0/10) |

## 3. ROC Plots
- `roc_covertrace.svg`
- `roc_flowsight.svg`
- `roc_gate.svg`
