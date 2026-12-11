"""Replay the held-out test captures once and tabulate them against the pass rule (#195).

Usage: python scripts/ReplayTestSet.py [--out eval/results/test_replay.csv]
Uses the live detection settings; changes none.
"""

import argparse
import csv

from backend.gkmkb.pipeline import run

TEST = [
    "dnscat_fast_2", "dnscat_slow_2", "dnscat_ramp_1", "iodine_fast_2", "iodine_slow_2",
    "benign_hard_local_arpa", "benign_hard_bursts",
]  # fmt: skip
FRESH = [
    "dnscat_fresh2_fast", "iodine_fresh2_fast", "benign_fresh2_chains", "benign_fresh2_slugs",
]  # fmt: skip
TUNE = [
    "tunnel_dns_tool", "benign_dns_generated", "dnscat_fast_1", "dnscat_slow_1",
    "iodine_fast_1", "iodine_slow_1", "iodine_ramp_1", "benign_hard_cdn",
    "benign_hard_hexnames", "benign_hard_hexonly", "dnscat_fresh_fast", "iodine_fresh_fast",
    "benign_fresh_hexmix", "benign_fresh_longnames",
]  # fmt: skip
DEMO = {"dns_tunnel_plus_benign": 1, "single_signal_control": 0, "hard_benign_dns": 0}


def best(result, source):
    scores = [d.score for d in result.detections if d.source == source]
    return max(scores) if scores else 0.0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=None)
    ap.add_argument(
        "--only", choices=["fresh", "test", "tune", "demo"], help="replay one group only"
    )
    args = ap.parse_args()
    rows = []
    for group, names, root in [
        ("fresh", FRESH, "data/test"),
        ("test", TEST, "data/test"),
        ("tune", TUNE, "data/test"),
    ] + [("demo", list(DEMO), "data/demo")]:
        if args.only and args.only != group:
            continue
        for n in names:
            r = run(f"{root}/{n}.pcap")
            kind = (
                "tunnel"
                if DEMO.get(n, 0) or n.startswith(("dnscat", "iodine", "tunnel"))
                else "benign"
            )
            slow = "slow" in n
            labels = sorted({d.label for d in r.detections})
            rows.append(
                {
                    "set": group, "capture": n, "kind": kind, "slow": slow,
                    "flowsight": round(best(r, "flowsight"), 2),
                    "covertrace": round(best(r, "covertrace"), 2),
                    "labels": "|".join(labels), "alerts": len(r.alerts),
                }
            )  # fmt: skip
    w = csv.DictWriter(open(args.out, "w", newline="") if args.out else __import__("sys").stdout,
                       fieldnames=list(rows[0]), lineterminator="\n")  # fmt: skip
    w.writeheader()
    w.writerows(rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
