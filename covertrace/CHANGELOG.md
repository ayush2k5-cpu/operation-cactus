# CoverTrace Changelog

Per-ticket log of what was built, what bugs were found, and what real-world
scenarios were tested. Every entry has evidence (test names, commit hashes).

---

## Ticket #47 — Episodes, skip-list and DNS shape rules
**PR:** #162 (merged into mod/covertrace)
**Commits:** `ff8cbda`, `99542d0`, `523599c`, `e45e901`, `6002b32`

### What was built
- **Episode handling:** per-Entity flagging with quiet-window reset (60s configurable).
  After a flag, further traffic is suppressed. After a full quiet window with no
  non-skipped DNS, the Entity resets and can be flagged again.
- **Skip-list:** configurable suffix list (`.local`, `.arpa`, `cloudfront.net`,
  `akamaiedge.net`). A flow is skipped only if ALL its queries match. Skip runs
  AFTER rule matching so IOC rules still fire on CDN DNS.
- **DNS shape checker:** three rules — long names (>50 chars), TXT/NULL ratio
  (>50%), query burst (>20 in 10s). Burst is a supporting signal only.
- **Settings:** all thresholds and the skip-list live in `settings.toml`.

### Bugs found and fixed (real-world audit)

| # | Bug | Scenario | Fix |
|---|-----|----------|-----|
| 1 | Skip-list ran before rules | `src_ip` IOC on CDN DNS silently skipped | Rules fire first; skip only blocks checkers |
| 2 | CDN flows updated `_last_seen` | CDN queries keep episode alive forever | Skipped flows don't update `_last_seen` |
| 3 | `reset_entity()` left stale buffers | Old labels/queries carry across episodes | Both checkers clear buffers on reset |
| 4 | Non-DNS flows updated `_last_seen` | HTTP/TCP to shared resolver IP blocks re-flag | `_last_seen` only updates for DNS flows |
| 5 | Burst alone too noisy | Normal browsing DNS burst triggers detection | Burst demoted to supporting signal |

### Design decisions
- Burst as supporting signal: 20 queries in 10s is easy to hit during page loads.
  Making burst a primary signal causes false positives on benign traffic. It now
  only boosts score alongside a primary signal (long names or TXT/NULL).
- `min_queries = 20`: prevents firing on tiny samples. At typical tunnel rates
  (1–10 qps), evaluates within 2–20 seconds.
- `shape_min_name_len = 50`: catches base32 tunnel labels (32+ chars + suffix)
  while clearing most legitimate domains.

### Tests (19 total)
- Episode: suppress, re-flag, boundary, CDN gap, non-DNS gap, multi-entity
- Skip-list: CDN, .local, unlisted suffix, mixed flow, rule through skip
- Shape: long names fire/quiet, TXT ratio fire/quiet, burst alone/boosted/slow
- Settings: threshold override

---

## Ticket #48 — ICMP timing chi-square and adaptive DNS entropy baseline

### What was built
- **ICMP timing checker** (`icmp_timing.py`): collects ping timestamps per Entity
  over a 60s sliding window. With 20+ pings, bins inter-arrival gaps into 10 bins
  and runs a chi-square test against the uniform distribution. Regular patterns
  (single-interval or two-level) produce high chi-square (clustered bins); normal
  jittery pings score low (spread across bins). Threshold: 30.0 (p<0.001 for 9 df).
  Includes 10ms dedup to strip echo-reply timestamps from bidirectional captures.
- **Adaptive baseline** (`baseline.py`): rolling mean+stddev of subdomain-label
  entropy over 15 minutes. Threshold = max(floor=3.0, mean + 3*std). Static 3.5
  until 50 labels seen. Only non-flagged Entities feed it. Memory-only.
- **Detector wiring** (`detector.py`): IcmpTimingChecker added as 3rd checker.
  Baseline fed before checkers run. Entropy detector threshold updated from baseline
  each flow. ICMP flows keep episodes alive via `_last_seen`.
- **Settings**: 7 new keys in `settings.toml` for ICMP and baseline config.

### Bugs found and fixed (real-world audit)

| # | Bug | Scenario | Fix |
|---|-----|----------|-----|
| 1 | Bidirectional ICMP false positive | ReplaySource groups both directions into one flow. Normal pings create a two-level pattern (request + reply timestamps) that triggers the chi-square test | Added 10ms timestamp dedup in IcmpTimingChecker — strips reply timestamps before computing gaps |

### Known limitations
- ICMP type info not in contracts: `icmp_ts` includes all ICMP types (echo request,
  reply, unreachable, etc.). The dedup mitigates echo reply noise but other ICMP
  types with regular timing could still cause false positives. Full fix requires
  adding ICMP type to FlowRecord (contracts change — Ayush only).
- Adaptive baseline self-dampening: unflagged high-entropy traffic raises the 3*sigma
  threshold before the entity accumulates min_queries, making detection harder for
  gradually introduced tunnel traffic. This is conservative by design.

### Design decisions
- **Chi-square threshold 30.0**: corresponds to p<0.001 for 9 degrees of freedom
  (10 bins). Chosen to minimize false positives on jittery real-world pings.
- **10ms dedup window**: covers LAN round-trip times (typically <5ms). WAN pings
  with RTT >10ms may retain reply timestamps, but their natural jitter spreads
  gaps across bins, keeping chi-square low.
- **Baseline floor 3.0**: prevents the threshold from dropping below a safe minimum.
  Even in a low-entropy network (e.g., all www/mail/ns1), random tunnel labels
  (entropy ~3.5+) are still caught.
- **min_labels=50**: enough samples for a stable mean+std estimate before switching
  from the static threshold.

### Tests (11 total)
- ICMP timing: regular fires, two-level fires, uneven quiet, min_pings, bidir dedup
- Episode: ICMP suppress and re-flag after quiet window
- Baseline: two-normals different outcomes, flagged entity excluded, static limit,
  floor enforcement
- Settings: chi-square threshold override

---

## ICMP timing false alarms on ordinary pings

- Trim the smallest and largest 10% of gaps after timestamp deduplication to
  remove outliers such as lost pings.
- Score gaps with a coefficient of variation below `icmp_exact_cv` (0.0005) as
  a single cluster. Keep other gaps below `icmp_min_cv` (0.1) quiet. Apply the
  existing chi-square test and threshold to the remaining cases.
- Regression tests cover exponential and Gaussian jitter for seeds 0 through
  99, two lost pings, exact and two-level patterns, and TOML overrides of both
  settings.
