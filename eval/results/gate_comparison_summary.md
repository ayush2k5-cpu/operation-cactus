# Gate vs. Single-Detector Evaluation Summary (#88)

- **Seed:** `42`
- **Gate Threshold (chosen strictly on tuning set):** `0.70`
- **Tuning Set (2 captures):** `data/eval/benign_dns.pcap`, `data/eval/tunnel_dns.pcap`

## 1. Crafted Held-Out Results (Synthetic, Includes Hard Benign)

> **Note:** the crafted control favours the gate by design.

- **Held-out captures:** `data/demo/dns_tunnel_plus_benign.pcap`, `data/demo/hard_benign_dns.pcap`, `data/demo/single_signal_control.pcap`

| Target | Threshold | Hits | Misses | False Alarms | True Negatives | Precision | Recall | F1 | FAR | Crafted AUC |
|---|---|---|---|---|---|---|---|---|---|---|
| covertrace | 0.70 | 1 | 0 | 0 | 3 | 1.0000 (1/1) | 1.0000 (1/1) | 1.0000 (2/2) | 0.0000 (0/3) | 1.0000 |
| flowsight | 0.70 | 1 | 0 | 1 | 2 | 0.5000 (1/2) | 1.0000 (1/1) | 0.6667 (2/3) | 0.3333 (1/3) | 0.8333 |
| gate | 0.70 | 1 | 0 | 0 | 3 | 1.0000 (1/1) | 1.0000 (1/1) | 1.0000 (2/2) | 0.0000 (0/3) | 1.0000 |

### Crafted Equal-Hits False Alarm Comparison

| Target Hits | Detector / Gate | Threshold | False Alarms | True Negatives | FAR |
|---|---|---|---|---|---|
| 1 | covertrace | 0.90 | 0 | 3 | 0.0000 (0/3) |
| 1 | flowsight | 0.70 | 1 | 2 | 0.3333 (1/3) |
| 1 | gate | 0.70 | 0 | 3 | 0.0000 (0/3) |
| 0 | covertrace | 1.00 | 0 | 3 | 0.0000 (0/3) |
| 0 | flowsight | 1.00 | 0 | 3 | 0.0000 (0/3) |
| 0 | gate | 1.00 | 0 | 3 | 0.0000 (0/3) |

## 2. Real Tool-Generated Results (`data/test/`)

- **Captures:** `data/test/benign_dns_generated.pcap`, `data/test/tunnel_dns_tool.pcap`
- **Note:** Only 1 `dnscat2` tunnel capture and 1 generated benign capture exist with parseable DNS queries (`CIC-Bell-DNS-EXF-2021` is excluded because `ReplaySource` drops its raw UDP/53 queries); evaluated unsplit at the tuned threshold.

| Target | Threshold | Hits | Misses | False Alarms | True Negatives | Precision | Recall | F1 | FAR |
|---|---|---|---|---|---|---|---|---|---|
| covertrace | 0.70 | 0 | 1 | 0 | 1 | n/a (0/0) | 0.0000 (0/1) | 0.0000 (0/1) | 0.0000 (0/1) |
| flowsight | 0.70 | 1 | 0 | 1 | 0 | 0.5000 (1/2) | 1.0000 (1/1) | 0.6667 (2/3) | 1.0000 (1/1) |
| gate | 0.70 | 0 | 1 | 0 | 1 | n/a (0/0) | 0.0000 (0/1) | 0.0000 (0/1) | 0.0000 (0/1) |

### Real Equal-Hits False Alarm Comparison

| Target Hits | Detector / Gate | Threshold | False Alarms | True Negatives | FAR |
|---|---|---|---|---|---|
| 1 | covertrace | 0.50 | 0 | 1 | 0.0000 (0/1) |
| 1 | flowsight | 0.80 | 0 | 1 | 0.0000 (0/1) |
| 1 | gate | 0.50 | 0 | 1 | 0.0000 (0/1) |
| 0 | covertrace | 1.00 | 0 | 1 | 0.0000 (0/1) |
| 0 | flowsight | 1.00 | 0 | 1 | 0.0000 (0/1) |
| 0 | gate | 1.00 | 0 | 1 | 0.0000 (0/1) |

## 3. ROC Plots
- `roc_covertrace.svg`
- `roc_flowsight.svg`
- `roc_gate.svg`
