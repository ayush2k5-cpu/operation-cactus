# MimicNet: Measured Deception Session Capture, ATT&CK Tagging, and Closed-Loop Rules for Operation Cactus

## Abstract

Passive covert-channel detectors raise an `Alert` when traffic looks anomalous, yet leave analysts without command context or faster re-detection on repeat attacks. We evaluate **MimicNet**, the deception and indicator-extraction layer paired with **CoverTrace** and **FlowSight** in Operation Cactus (GKMKB). Rather than modifying payload classifiers, MimicNet exposes synchronous Python entry points (`mimicnet.honeypot.play`, `mimicnet.honeypot.engage`, `mimicnet.shell.SshLikeShell`, and `mimicnet.rules.rules_from`) coupled with `eval.mitre.tag_events` and `CoverTrace.load_rules()`. Across `N = 500` fixed-seed (`seed = 42`) in-process iterations, `play()` completes in `0.0470 ± 0.0104 ms` (`p95 = 0.0588 ms`), `tag_events()` completes in `0.0151 ± 0.0022 ms`, `rules_from()` extracts `qname_suffix` and `src_ip` rules in `0.0097 ± 0.0023 ms`, and the combined stage pipeline executes in `0.0718 ± 0.0129 ms`. Under closed-loop replay of approved suffix Rules (`t.example.test`), detection on the committed demo pcap raises score from `0.9437` (`dns-shape`) to `1.0000` (`rule:rule-session-seed-42-suffix`), while multi-flow ephemeral-port replay cuts tunnel flows to first detection from `20` (`9.5000s`, score `0.7164`) to `1` (`0.0000s`, score `1.0000`). Active Rules incur `0` Rule hits across benign captures and fail cleanly on unrelated domains (`lab.test`, `alt-c2.example.test`). Docker container lifecycle execution was unavailable in this environment (`docker_runtime_measured = false`) and container timings are omitted.

## 1. Architecture as Implemented

- **SSH-like shell (`mimicnet.shell.SshLikeShell`):** Plain Python text service (explicitly not real SSH, no real login, no cryptography) producing JSON session events (`connect`, `command`, `disconnect`, `timeout`) over canned responses and deterministic seeded banner selection across `3` banners via `pick_banner(seed)` (`3` unique banners observed over `10` consecutive seeds).
- **In-process & containerized entry points (`mimicnet.honeypot`):** `play(alert_id, commands, settings)` runs `SshLikeShell` in memory for repeatable unit and evaluation runs. `engage(alert, commands, settings)` acquires a single synchronous `threading.Lock` (`_running`), refusing concurrent sessions via `EngageBusy` (`mean = 0.0094 ms` over `100` lock-refusal checks), and launches a restricted container configured with `image=python:3.12-slim`, `memory=128m`, `cpus=0.5`, `max_life_s=120`, `network_mode=none`, `read_only=True`, and `cap_drop=['ALL']`. These sandbox bounds reflect source configuration (`Settings`); live container startup and teardown timings were not executed or measured in this study.
- **Session tagging & Rule synthesis:** `eval.mitre.tag_events()` maps session `command` events deterministically across `8` verified `MITRE_TABLE` rows (`0` tags on unknown commands `id`, `pwd`, `ls`). `mimicnet.rules.rules_from()` emits proposed `covertrace` `Rule`s (`qname_suffix` and `src_ip`), which have no effect until promoted to `status='active'` and passed to `CoverTrace.load_rules()`.

## 2. Measured In-Process Execution Performance

Every measurement below was collected directly by `eval/benchmark_mimicnet.py --seed 42 --runs 500`.

| Pipeline Stage | N | Mean (ms) | Stdev (ms) | Median (ms) | p95 (ms) |
|---|---:|---:|---:|---:|---:|
| `play()` (`SshLikeShell`) | 500 | 0.0470 | 0.0104 | 0.0444 | 0.0588 |
| `tag_events()` (`eval.mitre`) | 500 | 0.0151 | 0.0022 | 0.0145 | 0.0202 |
| `rules_from()` (`mimicnet.rules`) | 500 | 0.0097 | 0.0023 | 0.0091 | 0.0127 |
| `EngageBusy` concurrency refusal | 100 | 0.0094 | 0.0028 | 0.0090 | 0.0104 |
| Combined (`play` + `tag` + `rules`) | 500 | 0.0718 | 0.0129 | 0.0681 | 0.0874 |

![In-process stage latency breakdown](../../eval/results/paper2_fig1_inprocess_latency.png)

## 3. MITRE ATT&CK Mapping Fidelity

Running `SCRIPTED_ATTACKER` (`['whoami', 'uname -a', 'cat /etc/passwd', 'iodine -f t.example.test', 'exit']`) triggers `6` verified technique tags with zero tags on unknown benign commands:

| Technique ID | Name | Evidence Line |
|---|---|---|
| `T1033` | System Owner/User Discovery | command matched user-discovery keyword 'whoami' [2026-11-14] |
| `T1082` | System Information Discovery | command matched system-info keyword 'uname' [2026-11-14] |
| `T1083` | File and Directory Discovery | command matched file-discovery keyword 'cat /etc/passwd' [2026-11-14] |
| `T1071.004` | Application Layer Protocol: DNS | command matched DNS-tunnel keyword 'iodine' [2026-11-14] |
| `T1572` | Protocol Tunneling | command matched tunneling keyword 'iodine -f' [2026-11-14] |
| `T1048` | Exfiltration Over Alternative Protocol | command matched exfiltration-channel keyword 'iodine' [2026-11-14] |

## 4. Closed-Loop Before vs After Approved Rule

Closed-loop metrics come directly from `eval/closed_loop_eval.py` (`--seed 42`). We disclose that the attacker command sequence is our fixed team-authored `SCRIPTED_ATTACKER`, and by design in `CoverTrace`, any `FlowRecord` matching an active `Rule` emits `Detection.score = 1.0` immediately.

| Dataset | Condition | Tunnel Flows to 1st Det | Seconds from Tunnel Start | Score | Label | Rule Hits |
|---|---|---:|---:|---:|---|---:|
| `data/demo/dns_tunnel_plus_benign.pcap` | without_rule | 1 | 31.9776 | 0.9437 | `dns-shape` | 0 |
| `data/demo/dns_tunnel_plus_benign.pcap` | with_approved_rule | 1 | 31.9776 | 1.0000 | `rule:rule-session-seed-42-suffix` | 1 |
| `seeded_multiflow_t_example_test` | without_rule | 20 | 9.5000 | 0.7164 | `dns-high-entropy` | 0 |
| `seeded_multiflow_t_example_test` | with_approved_rule | 1 | 0.0000 | 1.0000 | `rule:rule-session-seed-42-suffix` | 1 |

![Closed-loop acceleration and score comparison](../../eval/results/paper2_fig2_closed_loop_before_after.png)

On the committed demo capture (`data/demo/dns_tunnel_plus_benign.pcap`), constant source ports merge all `320` tunnel queries into `1` `FlowRecord`, so activating the Rule preserves timing (`31.9776s`, flow index `1`) while raising detection confidence from `0.9437` (`dns-shape`) to `1.0000`. On ephemeral-port multi-flow traffic (`seeded_multiflow_t_example_test`), statistical entropy waits until flow `20` (`9.5000s`), whereas the approved `Rule` fires on flow `1` (`0.0000s`).

## 5. Benign Specificity and Different-Domain Limitations

| Benign Dataset | Type | Flows | CoverTrace Detections | Rule Hits | False Alarms (>=0.70) |
|---|---|---:|---:|---:|---:|
| `data/demo/hard_benign_dns.pcap` | crafted | 1 | 0 | 0 | 0 |
| `data/eval/benign_dns.pcap` | crafted | 1 | 0 | 0 | 0 |
| `data/test/benign_dns_generated.pcap` | real | 125 | 0 | 0 | 0 |

| Unmatched Tunnel Dataset | Domain | Flows | Rule Hits | CoverTrace Detections | Max Score | Caught (>=0.70) |
|---|---|---:|---:|---:|---:|---|
| `data/test/tunnel_dns_tool.pcap` | `lab.test` | 1 | 0 | 1 | 0.5445 | no |
| `seeded_different_domain_tunnel` | `alt-c2.example.test` | 10 | 0 | 0 | 0.0000 | no |

![Rule specificity and different-domain limit](../../eval/results/paper2_fig3_mitre_and_limits.png)

### Stated Limitations
1. **Docker lifecycle not benchmarked live:** No container daemon ran during measurement (`docker_runtime_measured = false`), so `engage()` sandbox settings are reported strictly as code configuration.
2. **Team-authored attacker script and design score `1.0`:** Sessions execute `SCRIPTED_ATTACKER` rather than wild adversaries, and `CoverTrace` assigns score `1.0` to matching IoC rules by design.
3. **Exact indicator non-generalization:** Approved `qname_suffix` / `src_ip` Rules record `0` Rule hits on unrelated domains (`lab.test`, `alt-c2.example.test`); they accelerate detection solely for previously observed indicators.
4. **Control exclusion note:** `data/demo/single_signal_control.pcap` is excluded from benign Rule-hit counts because it intentionally sends `8` low-volume queries to `t.example.test`.
