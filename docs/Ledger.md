# Honesty ledger

Status on 2026-12-08, taken from `main` after releases #203 to #205. Expands `docs/specs/GkmkbSpec.md` section 8. The report and the slides claim only what this table marks Working.

## States

- **Working**: a merged PR and a passing test prove it.
- **Partial**: some of it is built and tested, the rest is not.
- **Stub**: placeholder code that lets the pipeline run. Its output carries a visible `[stub]` tag. Not a capability.
- **Designed**: written down in the spec, an ADR or a ticket. No code.

## Capabilities

| Capability | State | Evidence | Date | Owner |
|---|---|---|---|---|
| Shared contracts (FlowRecord, Detection, Alert, HoneypotSession, Rule) | Working | PR #34; `contracts/models.py`, `contracts/test_contracts.py` | 2026-10-20 | Ayush |
| Replay capture (pcap to FlowRecords) | Working | PR #37; `capture/replay.py`, `capture/test_replay.py` | 2026-10-20 | Ayush |
| C + libpcap live capture | Designed (stretch, ADR 0001) | `docs/adr/0001-CaptureReplayFirst.md`; no code | 2026-10-18 | Open |
| `gkmkb replay <pcap>` CLI | Working | PR #36, PR #42; `backend/gkmkb/cli.py`, `backend/test_pipeline.py`. A test asserts 1 alert on `10.0.2.20` for `data/demo/dns_tunnel_plus_benign.pcap` and 0 alerts for `data/demo/single_signal_control.pcap`. Prints no rule proposals yet | 2026-12-04 | Ayush |
| Correlation gate (ADR 0003) | Working | PR #36; `backend/gkmkb/gate.py`, `backend/test_gate.py`, `backend/test_pipeline.py` (one alert for both signals, none for entropy alone or cadence alone). Compared with each detector alone in PR #173 (`eval/results/gate_comparison_summary.md`) with a single 0.70 bar. Since PR #197 FlowSight counts at 0.6 and CoverTrace at 0.7; on the tuning captures every fast and ramp-up tunnel raises an Alert and benign traffic raises none. Held-out captures not yet run. The saved comparison results still describe the single bar | 2026-12-08 | Ayush |
| FlowSight | Partial | PRs #110, #112, #114, #170, #171, #179; `flowsight/detector.py`, `flowsight/features.py`, `eval/train_flowsight.py`, `flowsight/model.json`. Window, episodes, four features and a rule-based scorer, which stays the default. A trained classifier loads only when `model_path` is set. It is a weak second signal: it scores real tuning tunnels 0.60 and benign DNS 0.70 to 1.00. The classifier scores the tuning tunnels near 0, and its held-out score is not a detection rate (evaluation chapter 5.7) | 2026-12-08 | Bhargav |
| CoverTrace DNS subdomain entropy detector | Working | PR #41; `covertrace/entropy.py`, `covertrace/dns.py`, `covertrace/test_entropy.py`, `covertrace/test_dns.py` (flags 10.0.2.20 only on the demo pcap) | 2026-10-21 | Ayush (dispatcher) |
| CoverTrace other indicators (ICMP chi-square, HTTP/protocol checks) | Partial | PRs #163, #166; `covertrace/icmp_timing.py`, `covertrace/test_icmp_baseline.py`. Ping timing chi-square check, quiet on seeded jittery pings. Not tested on captured ping traffic. No HTTP or protocol checks | 2026-12-04 | Shivansh |
| CoverTrace overall | Partial | PRs #126, #162, #163, #165, #166; `covertrace/detector.py`, `covertrace/settings.toml`. DNS entropy, DNS shape rules, ping timing, skip-list, episodes and a learned DNS entropy limit. Long distinct hex names are scored against the 4.0 bit hex maximum (PR #201); not tested against benign long hex names. A slow ramp-up can still feed the Baseline before an Entity is flagged. No HTTP checks | 2026-12-08 | Shivansh |
| Lab DNS-tunnel and benign pcaps | Working | PR #39; `data/demo/*.pcap`, `data/tools/MakeDnsPcaps.py`, `data/MANIFEST.md` (crafted with scapy, seed 42, synthetic, not captured traffic; not yet opened by hand in Wireshark, see the manifest). Test use: `covertrace/test_dns.py` | 2026-10-21 | Ayush (dispatcher) |
| Tool-generated tunnel pcap (iodine or dnscat2) | Partial | PRs #160, #191, #202; 11 tunnel captures (`dnscat2` and `iodine`) and 4 generated benign captures in `data/test/`, split into tune and test in `data/MANIFEST.md`. One laptop with containers; test captures were replayed once when added | 2026-12-08 | Bhargav |
| Report outline with ethics and dataset sections | Partial | PRs #40, #177, #180; `docs/report/ReportOutline.md`, `eval/results/evaluation_chapter.md`. Outline plus a draft evaluation chapter. The other chapters are not written | 2026-12-04 | Sharukh |
| Evaluation harness and metrics | Partial | PRs #107 to #109, #173 to #177; `eval/`. Labels, metrics, runner and seeded comparison scripts with committed results. The committed comparison results use 1 real tunnel and 1 benign capture and predate the gate and hex changes. `CIC-Bell-DNS-EXF-2021` is left out of detector comparisons because replay reads no DNS queries from it | 2026-12-08 | Sharukh |
| Retrained Paper 1 baseline | Partial | PR #176; `eval/paper1_baseline.py`, `eval/results/paper1_baseline_summary.md`. Runs end to end on 4 crafted and 2 real Entities, trained on crafted captures. One false alarm on the hard benign capture. HTTP score stays 0.0 | 2026-12-04 | Sharukh |
| Consent record for captures | Working | PR #143; `docs/report/ConsentRecord.md`, `eval/test_consent.py`. One consent line per member, dated 2026-11-14. One capture logged (2026-11-28) | 2026-12-04 | Sharukh |
| Adaptive thresholds | Partial | PRs #163, #165, #174; `covertrace/baseline.py`, `eval/results/threshold_comparison_summary.md`. Learned DNS entropy limit, kept in memory only. Fewer false alarms than the fixed limit only on a seeded synthetic CDN stream. No learned normal for ping timing | 2026-12-04 | Shivansh |
| MimicNet honeypot with session recording | Partial | PR #111; `mimicnet/shell.py`, `mimicnet/honeypot.py`. SSH-like fake shell and `engage` in one locked-down container, container removed after the session; a real-Docker test passes in CI. Scripted attacker and fixed banner only. With `HONEYPOT_ENGAGE=1` the backend starts it from an Alert (PR #132), checked by hand in a browser with a real container; off by default, and the compose stack cannot start it (no Docker socket). Sessions now carry MITRE tags and propose Rules (PRs #146, #148, #149) | 2026-11-28 | Sharukh |
| MITRE tagging | Partial | PRs #139, #144, #146, #149; `eval/mitre.py`. Eight keyword rows with verified dates (2026-11-14), exact-match test on the scripted session, tags saved on engaged sessions and shown in the Console. This is table correctness, not accuracy | 2026-11-28 | Sharukh |
| Rule generation from sessions | Working | PR #148; `mimicnet/rules.py`, `mimicnet/test_rules.py`. A DNS suffix Rule from a tunnel command and an address Rule from the connect event, born proposed. Scripted attacker only | 2026-11-28 | Sharukh |
| Rule loading in CoverTrace | Partial | PR #148; `covertrace/detector.py`, `covertrace/test_detector.py`. Active Rules give a Detection with score 1.0. A Rule with any unknown match key matches nothing (PR #200) | 2026-12-08 | Sharukh |
| Fingerprint evasion (banner variation) | Partial | PRs #164, #167; `mimicnet/shell.py`, `mimicnet/test_fingerprint.py`. Seeded banner pick from a configurable list. Banner grab is only partly defended. A delay can be set (default zero) but its effect is not measured, so timing is not defended | 2026-12-04 | Shivansh |
| Closed-loop rules | Partial | PRs #149, #175; `mimicnet/test_closed_loop.py`, `eval/results/closed_loop_summary.md`. Measured with the scripted attacker on crafted data. An approved Rule does not catch a tunnel on another domain. `POST /api/rules` accepts only proposed Rules with a new id (PR #198) | 2026-12-08 | Sharukh |
| Backend REST, WebSocket, MongoDB, compose stack | Partial | PRs #103 to #106, #115, #127; `backend/gkmkb/api.py`, `storage.py`, `settings.py`, `compose.yaml`, `Dockerfile`. Event stream with replay IDs, replay API with background worker, WebSocket events, REST lists, close Alert, pcap list, session endpoint, in-memory store. The compose stack (Mongo and backend) was run by hand on one Windows laptop: both healthy, a replay stored 2 Detections and 1 Alert in Mongo, data folder read-only, volume kept on teardown. Not run on a clean machine. The Mongo store has no automated test against a real database. Rules endpoints and live rule messages added (PR #145). The Console is in the stack with port settings (PR #199), run by hand once: all services healthy, one replay gave 2 Detections and 1 Alert. The image does not copy `eval/`, which engagement imports. The Mongo rule list is not sorted newest first | 2026-12-08 | Ayush |
| Dashboard | Partial | PRs #122, #123, #124, #125, #128; `dashboard/` (Vite, React, TypeScript, Vitest, recharts). Replay picker and live feed, Detections with their features, Alerts with close, past Replays list and detail, threshold compare view labelled "from Detections", styled by hand. 45 tests against a fake backend, plus a manual browser check of the live, Replays and Compare views. An engaged Alert opens a session view (attacker address, events in time order). PRs #146, #147 add MITRE tags in the session view and a Rules view with approve and reject. Served by the compose stack (PR #199) | 2026-12-08 | Ayush |

## Plain statements

- FlowSight runs as a rule-based scorer on four window features. Its trained classifier is off by default.
- CoverTrace checks DNS entropy, DNS shape and ping timing. It has no HTTP check.
- Most pcaps are crafted lab data. The real tool-generated captures come from one laptop and the test half has not been run under the current Gate, so no detection rate is quoted.
- The tests on `main` give 542 passed, 31 skipped (`pytest -q`, run 2026-12-08 on one Windows laptop).
- `python scripts/demo.py` passed 11 of 11 steps with a real container on `382e2ee`, on that one laptop with port 8000 changed to 8010 by a temporary wrapper. Not run on a clean machine.

## Update rule

Update this file in every PR that changes a capability's state. Keep the spec section 8 table in step with it.
