# Paper 1 Fused 8-Feature Logistic Regression Baseline (#87)

- Seed: `42`
- Features (`8`): `flow_avg_pkt_size_log, flow_pkt_size_variance, flow_iat_mean_ms, flow_burst_ratio, dns_subdomain_entropy, icmp_timing_chi2, http_header_anomaly_score, protocol_struct_deviation`
- Prior Paper 1 citation (outside all metric tables): Synthetic, from the paper: Paper 1's fused 8-feature logistic regression benchmark reported 96.0% accuracy and 0.970 AUC on 1,000 synthetic records; those synthetic figures are prior baseline context only and are never combined with engine or lab capture tables.

## 1. Crafted Captures (Engine Capture Split)

- Train captures (capture-disjoint): data/eval/benign_dns.pcap, data/eval/tunnel_dns.pcap
- Test captures (capture-disjoint): data/demo/dns_tunnel_plus_benign.pcap, data/demo/hard_benign_dns.pcap, data/demo/single_signal_control.pcap
- Note: Trained on engine crafted tuning split; tested on capture-disjoint crafted held-out split.

| Threshold | Hits | Misses | FA | TN | Precision | Recall | F1 | FAR | ROC AUC |
|---:|---:|---:|---:|---:|---|---|---|---|---:|
| 0.50 | 1 | 0 | 1 | 2 | 0.5000 (1/2) | 1.0000 (1/1) | 0.6667 (2/3) | 0.3333 (1/3) | 1.0000 |
| 0.70 | 1 | 0 | 1 | 2 | 0.5000 (1/2) | 1.0000 (1/1) | 0.6667 (2/3) | 0.3333 (1/3) | 1.0000 |

| Capture | Entity | True Label | Predicted P(tunnel) |
|---|---|---|---:|
| data/demo/dns_tunnel_plus_benign.pcap | 10.0.1.10->10.0.0.53 | benign | 0.1467 |
| data/demo/dns_tunnel_plus_benign.pcap | 10.0.2.20->10.0.0.53 | tunnel | 0.8533 |
| data/demo/hard_benign_dns.pcap | 10.0.1.11->10.0.0.53 | benign | 0.8152 |
| data/demo/single_signal_control.pcap | 10.0.3.30->10.0.0.53 | benign | 0.3534 |

## 2. Real Captures (Separate Output File)

- Train captures (capture-disjoint): data/eval/benign_dns.pcap, data/eval/tunnel_dns.pcap
- Test captures (capture-disjoint): data/test/benign_dns_generated.pcap, data/test/tunnel_dns_tool.pcap
- Note: data/test holds only 1 benign (benign_dns_generated.pcap) and 1 tunnel (tunnel_dns_tool.pcap) capture with CIC-Bell-DNS-EXF-2021 excluded (ReplaySource yields empty dns_queries); real train/test within data/test is single-class per fold, so the model is trained capture-disjointly on crafted tuning pcaps and tested on all real captures. HTTP header anomaly stays 0.0 on DNS-only pcaps.

| Threshold | Hits | Misses | FA | TN | Precision | Recall | F1 | FAR | ROC AUC |
|---:|---:|---:|---:|---:|---|---|---|---|---:|
| 0.50 | 1 | 0 | 0 | 1 | 1.0000 (1/1) | 1.0000 (1/1) | 1.0000 (2/2) | 0.0000 (0/1) | 1.0000 |
| 0.70 | 1 | 0 | 0 | 1 | 1.0000 (1/1) | 1.0000 (1/1) | 1.0000 (2/2) | 0.0000 (0/1) | 1.0000 |

| Capture | Entity | True Label | Predicted P(tunnel) |
|---|---|---|---:|
| data/test/benign_dns_generated.pcap | 10.77.0.3->10.77.0.4 | benign | 0.1748 |
| data/test/tunnel_dns_tool.pcap | 10.77.0.3->10.77.0.2 | tunnel | 1.0000 |
