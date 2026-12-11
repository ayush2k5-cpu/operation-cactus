# Paper 1 Fused 8-Feature Logistic Regression Baseline (#87)

- Seed: `42`
- Features (`8`): `flow_avg_pkt_size_log, flow_pkt_size_variance, flow_iat_mean_ms, flow_burst_ratio, dns_subdomain_entropy, icmp_timing_chi2, http_header_anomaly_score, protocol_struct_deviation`
- Prior Paper 1 citation (outside all metric tables): Synthetic, from the paper: Paper 1's fused 8-feature logistic regression benchmark reported 96.0% accuracy and 0.970 AUC on 1,000 synthetic records; those synthetic figures are prior baseline context only and are never combined with engine or lab capture tables.

## 1. Crafted Captures (Engine Capture Split)

- Train captures (capture-disjoint): data/demo/dns_tunnel_plus_benign.pcap, data/demo/single_signal_control.pcap
- Test captures (capture-disjoint): data/demo/hard_benign_dns.pcap
- Note: Trained on engine crafted tuning split; tested on capture-disjoint crafted held-out split.

| Threshold | Hits | Misses | FA | TN | Precision | Recall | F1 | FAR | ROC AUC |
|---:|---:|---:|---:|---:|---|---|---|---|---:|
| 0.50 | 0 | 0 | 1 | 0 | 0.0000 (0/1) | n/a (0/0) | 0.0000 (0/1) | 1.0000 (1/1) | n/a |
| 0.70 | 0 | 0 | 1 | 0 | 0.0000 (0/1) | n/a (0/0) | 0.0000 (0/1) | 1.0000 (1/1) | n/a |

| Capture | Entity | True Label | Predicted P(tunnel) |
|---|---|---|---:|
| data/demo/hard_benign_dns.pcap | 10.0.1.11->10.0.0.53 | benign | 0.8126 |

## 2. Real Captures (Separate Output File)

- Train captures (capture-disjoint): data/test/benign_fresh2_slugs.pcap, data/test/benign_fresh_hexmix.pcap, data/test/benign_hard_bursts.pcap, data/test/benign_hard_hexnames.pcap, data/test/benign_hard_hexonly.pcap, data/test/dnscat_slow_1.pcap, data/test/dnscat_slow_2.pcap, data/test/iodine_fast_1.pcap, data/test/iodine_fast_2.pcap, data/test/iodine_slow_1.pcap, data/test/iodine_slow_2.pcap, data/test/tunnel_dns_tool.pcap
- Test captures (capture-disjoint): data/test/benign_dns_generated.pcap, data/test/benign_fresh2_chains.pcap, data/test/benign_fresh_longnames.pcap, data/test/benign_hard_cdn.pcap, data/test/benign_hard_local_arpa.pcap, data/test/dnscat_fast_1.pcap, data/test/dnscat_fast_2.pcap, data/test/dnscat_fresh2_fast.pcap, data/test/dnscat_fresh_fast.pcap, data/test/dnscat_ramp_1.pcap, data/test/iodine_fresh2_fast.pcap, data/test/iodine_fresh_fast.pcap, data/test/iodine_ramp_1.pcap
- Note: Stratified capture-disjoint real train/test split.

| Threshold | Hits | Misses | FA | TN | Precision | Recall | F1 | FAR | ROC AUC |
|---:|---:|---:|---:|---:|---|---|---|---|---:|
| 0.50 | 8 | 0 | 1 | 4 | 0.8889 (8/9) | 1.0000 (8/8) | 0.9412 (16/17) | 0.2000 (1/5) | 1.0000 |
| 0.70 | 8 | 0 | 1 | 4 | 0.8889 (8/9) | 1.0000 (8/8) | 0.9412 (16/17) | 0.2000 (1/5) | 1.0000 |

| Capture | Entity | True Label | Predicted P(tunnel) |
|---|---|---|---:|
| data/test/benign_dns_generated.pcap | 10.77.0.3->10.77.0.4 | benign | 0.0005 |
| data/test/benign_fresh2_chains.pcap | 10.77.0.3->10.77.0.2 | benign | 0.2223 |
| data/test/benign_fresh_longnames.pcap | 10.77.0.3->10.77.0.2 | benign | 0.7629 |
| data/test/benign_hard_cdn.pcap | 10.77.0.3->10.77.0.2 | benign | 0.3549 |
| data/test/benign_hard_local_arpa.pcap | 10.77.0.3->10.77.0.2 | benign | 0.0084 |
| data/test/dnscat_fast_1.pcap | 10.77.0.3->10.77.0.2 | tunnel | 0.9343 |
| data/test/dnscat_fast_2.pcap | 10.77.0.3->10.77.0.2 | tunnel | 0.9789 |
| data/test/dnscat_fresh2_fast.pcap | 10.77.0.3->10.77.0.2 | tunnel | 0.9540 |
| data/test/dnscat_fresh_fast.pcap | 10.77.0.3->10.77.0.2 | tunnel | 0.9274 |
| data/test/dnscat_ramp_1.pcap | 10.77.0.3->10.77.0.2 | tunnel | 0.9287 |
| data/test/iodine_fresh2_fast.pcap | 10.77.0.3->10.77.0.2 | tunnel | 0.8775 |
| data/test/iodine_fresh_fast.pcap | 10.77.0.3->10.77.0.2 | tunnel | 0.8236 |
| data/test/iodine_ramp_1.pcap | 10.77.0.3->10.77.0.2 | tunnel | 0.8872 |
