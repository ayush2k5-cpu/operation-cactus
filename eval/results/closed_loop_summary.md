# Closed Loop Evaluation: Before vs After an Approved Rule (#90)

- Seed: `42`
- Session: `session-seed-42` (service=`ssh-like`, mitre=`T1033, T1082, T1083, T1071.004, T1572, T1048`)
- Approved Rules: `rule-session-seed-42-suffix ({'qname_suffix': 't.example.test'}); rule-session-seed-42-addr ({'src_ip': '192.0.2.50'})`
- Attacker disclosure: the honeypot session uses our fixed team-authored SCRIPTED_ATTACKER commands (no real attacker traffic).
- Score note: a CoverTrace Rule hit scores 1.0 by design on the matching FlowRecord.

## 1. Before vs After Approved Rule

| Dataset | Type | Condition | Tunnel Flows to 1st Det | Pcap Flows | Seconds (from tunnel start) | Score | Label | Rule Hits |
|---|---|---|---:|---:|---:|---:|---|---:|
| data/demo/dns_tunnel_plus_benign.pcap | crafted_pcap | without_rule | 1 | 2 | 31.9776 | 0.9313 | dns-shape | 0 |
| data/demo/dns_tunnel_plus_benign.pcap | crafted_pcap | with_approved_rule | 1 | 2 | 31.9776 | 1.0000 | rule:rule-session-seed-42-suffix | 1 |
| seeded_multiflow_t_example_test | crafted_multiflow | without_rule | 20 | 20 | 9.5000 | 0.7164 | dns-high-entropy | 0 |
| seeded_multiflow_t_example_test | crafted_multiflow | with_approved_rule | 1 | 1 | 0.0000 | 1.0000 | rule:rule-session-seed-42-suffix | 1 |

## 2. Benign Replay with Active Rules

- Note: `single_signal_control.pcap` is excluded here because it intentionally sends 8 low-count queries to the attacker suffix `t.example.test`.

| Dataset | Type | Flows | CoverTrace Detections | Rule Hits | False Alarms (>=0.70) |
|---|---|---:|---:|---:|---:|
| data/demo/hard_benign_dns.pcap | crafted | 1 | 0 | 0 | 0 |
| data/test/benign_dns_generated.pcap | real | 125 | 0 | 0 | 0 |
| data/test/benign_fresh2_chains.pcap | real | 176 | 0 | 0 | 0 |
| data/test/benign_fresh2_slugs.pcap | real | 108 | 0 | 0 | 0 |
| data/test/benign_fresh_hexmix.pcap | real | 120 | 0 | 0 | 0 |
| data/test/benign_fresh_longnames.pcap | real | 175 | 0 | 0 | 0 |
| data/test/benign_hard_bursts.pcap | real | 89 | 0 | 0 | 0 |
| data/test/benign_hard_cdn.pcap | real | 80 | 0 | 0 | 0 |
| data/test/benign_hard_hexnames.pcap | real | 180 | 0 | 0 | 0 |
| data/test/benign_hard_hexonly.pcap | real | 132 | 0 | 0 | 0 |
| data/test/benign_hard_local_arpa.pcap | real | 105 | 0 | 0 | 0 |

## 3. Different-Domain Tunnel Limit

- Limit: approved IoC Rules match only the extracted tunnel domain suffix (t.example.test) or attacker source IP (192.0.2.50) and do not catch a tunnel on a different domain.

| Dataset | Type | Domain | Flows | Rule Hits | CoverTrace Detections | Max Score | Caught (>=0.70) |
|---|---|---|---:|---:|---:|---:|---|
| data/test/tunnel_dns_tool.pcap | real | lab.test | 1 | 0 | 1 | 0.9084 | yes |
| seeded_different_domain_tunnel | crafted_multiflow | alt-c2.example.test | 10 | 0 | 0 | 0.0000 | no |
