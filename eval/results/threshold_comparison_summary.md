# Fixed 3.5-bit Limit vs Learned Baseline Comparison (#89)

- Seed: `42`
- Demo guard: Demo step 7 (Threshold compare in Console: same traffic, two baselines, two cutoffs) is kept strictly apart and is not reported as an evaluation number.

## 1. Committed Crafted Captures

- Note: Benign captures run before hard_benign and tunnel captures so learned Baseline warms; isolated per-file tunnel replays remain cold (<50 labels) at 3.5 bits.

### Fixed vs Learned at default score_cut = 0.70

| Mode | Baseline bits (min..max) | Hits | Misses | FA | TN | Entropy Hits | Entropy FA | Precision | Recall | FAR |
|---|---|---:|---:|---:|---:|---:|---:|---|---|---|
| fixed | 3.500..3.500 | 1 | 0 | 0 | 3 | 1 | 0 | 1.0000 (1/1) | 1.0000 (1/1) | 0.0000 (0/3) |
| learned | 3.500..5.578 | 1 | 0 | 0 | 3 | 0 | 0 | 1.0000 (1/1) | 1.0000 (1/1) | 0.0000 (0/3) |

### False alarms at equal hits across swept score_cut

| Hits | Mode | Score cut | False alarms | TN | FAR |
|---:|---|---:|---:|---:|---|
| 1 | fixed | 0.90 | 0 | 3 | 0.0000 (0/3) |
| 1 | learned | 0.90 | 0 | 3 | 0.0000 (0/3) |
| 0 | fixed | 1.00 | 0 | 3 | 0.0000 (0/3) |
| 0 | learned | 1.00 | 0 | 3 | 0.0000 (0/3) |

## 2. Seeded CDN-Style Benign Stress (Crafted)

- Note: Seeded synthetic CDN-style benign stream with unlisted high-entropy cache-key subdomains (>3.5 bits, spaced below burst threshold) to exercise fixed vs learned false-alarm separation at equal hits.

### Fixed vs Learned at default score_cut = 0.70

| Mode | Baseline bits (min..max) | Hits | Misses | FA | TN | Entropy Hits | Entropy FA | Precision | Recall | FAR |
|---|---|---:|---:|---:|---:|---:|---:|---|---|---|
| fixed | 3.500..3.500 | 1 | 0 | 1 | 6 | 1 | 1 | 0.5000 (1/2) | 1.0000 (1/1) | 0.1429 (1/7) |
| learned | 3.500..6.306 | 1 | 0 | 0 | 7 | 0 | 0 | 1.0000 (1/1) | 1.0000 (1/1) | 0.0000 (0/7) |

### False alarms at equal hits across swept score_cut

| Hits | Mode | Score cut | False alarms | TN | FAR |
|---:|---|---:|---:|---:|---|
| 1 | fixed | 1.00 | 0 | 7 | 0.0000 (0/7) |
| 1 | learned | 1.00 | 0 | 7 | 0.0000 (0/7) |

## 3. Committed Real Captures

- Note: Evaluated on data/test tool-generated captures (dnscat2 + dig benign); CIC-Bell-DNS-EXF-2021 excluded (ReplaySource yields empty dns_queries).

### Fixed vs Learned at default score_cut = 0.70

| Mode | Baseline bits (min..max) | Hits | Misses | FA | TN | Entropy Hits | Entropy FA | Precision | Recall | FAR |
|---|---|---:|---:|---:|---:|---:|---:|---|---|---|
| fixed | 3.500..3.500 | 8 | 7 | 0 | 10 | 2 | 0 | 1.0000 (8/8) | 0.5333 (8/15) | 0.0000 (0/10) |
| learned | 3.500..8.350 | 8 | 7 | 0 | 10 | 2 | 0 | 1.0000 (8/8) | 0.5333 (8/15) | 0.0000 (0/10) |

### False alarms at equal hits across swept score_cut

| Hits | Mode | Score cut | False alarms | TN | FAR |
|---:|---|---:|---:|---:|---|
| 8 | fixed | 0.90 | 0 | 10 | 0.0000 (0/10) |
| 8 | learned | 0.90 | 0 | 10 | 0.0000 (0/10) |
| 6 | fixed | 1.00 | 0 | 10 | 0.0000 (0/10) |
| 6 | learned | 1.00 | 0 | 10 | 0.0000 (0/10) |
