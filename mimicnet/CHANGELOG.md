# MimicNet Changelog

Per-ticket log of what was built, what bugs were found, and what real-world
scenarios were tested. Every entry has evidence (test names, commit hashes).

---

## Ticket #59 — Banner and timing variation

### What was built
- **Seeded banner selection** (`shell.py`): a list of three SSH-like banners and
  a `pick_banner(seed)` function that deterministically chooses one using
  `random.Random(seed).choice()`. Same seed always gives the same banner;
  different seeds can give different banners.
- **Response delay** (`shell.py`): `SshLikeShell` accepts a `delay_range`
  (min, max seconds) and a `seed`. Before every `feed()` call, a seeded random
  delay in that range is applied via `time.sleep`. Default is (0, 0) so existing
  tests are unaffected.
- **Settings wiring** (`honeypot.py`): three new settings — `banner_seed`,
  `delay_min_s`, `delay_max_s` — backed by environment variables. Both `play()`
  and `engage()` resolve the seed, pick the banner, and pass the delay to the
  shell. `HONEYPOT_BANNERS` accepts a non-empty JSON list of strings. The
  container receives the host's selected text in `GKMKB_BANNER` and uses
  `GKMKB_BANNER_SEED`, `GKMKB_DELAY_MIN`, and `GKMKB_DELAY_MAX` for response delays.

### Defended probes
- **Banner grab: PARTLY DEFENDED:** banner varies per seed; the command replies
  are unchanged and can still identify the service.
- **Timing analysis: NOT DEFENDED.** A small delay is added but its effectiveness
  has not been measured. Until measured, timing stays "not defended".
- **TLS fingerprint: NOT DEFENDED.** No TLS in the SSH-like shell.
- **Process fingerprint: NOT DEFENDED.** Not in scope.

### Bugs found and fixed (real-world audit)

| # | Bug | Scenario | Fix |
|---|-----|----------|-----|
| 1 | Alert contract requires ≥2 detection_ids | Test ALERT with 1 id caused pydantic ValidationError at import time | Used 2 detection_ids in test fixture |

No other bugs found. Audited: seed determinism, container env var passing,
delay on exit commands (acceptable — mimics processing time), default delay
(0,0) backward-compatible, FakeContainer tests unaffected by banner change.

### Design decisions
- **Three default banners**: each identifies the service as "SSH-like".
- **Seeded PRNG for reproducibility**: the same seed always gives the same banner,
  which makes demo runs and debugging deterministic.
- **Default delay (0, 0)**: no delay unless explicitly configured, so existing
  tests and fast in-process `play()` calls are unaffected.
- **Random seed when None**: when `banner_seed` is not set, each session gets a
  random seed from `random.randrange(2**32)`, giving a random banner per session.

### Tests
- Banner: different seeds → different banners, same seed → same banner
- Probe: banner-grab probe sees banners from the list, sees variation
- Wiring: play() uses seeded banner, play() across seeds gives variation,
  engage() passes the selected banner to the container, and the shell logs it
- Settings: default banner wording, custom banners for play() and engage(), and
  invalid banner settings
- Delay: delay_range wired, default is zero
