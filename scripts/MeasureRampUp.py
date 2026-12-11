"""Measure how a slow-starting tunnel moves CoverTrace's learned entropy limit (#194).

Replays one capture through a fresh CoverTrace and prints the learned limit over time,
the mean label entropy of the traffic, and when (and how strongly) the entity is flagged.
Measurement only: no detection setting is changed.

Usage: python scripts/MeasureRampUp.py data/test/iodine_ramp_1.pcap [--step 15]
"""

import argparse
import csv
import sys
from pathlib import Path

from capture.replay import ReplaySource
from covertrace.detector import CoverTrace
from covertrace.entropy import shannon_entropy


def split_per_query(flow):
    """One flow per query: how a tunnel that changes source port for every query looks."""
    for i, q in enumerate(flow.dns_queries):
        yield flow.model_copy(
            update={
                "flow_id": f"{flow.flow_id}-q{i}",
                "src_port": 40000 + i % 20000,
                "start_ts": q.ts,
                "end_ts": q.ts,
                "dns_queries": [q],
                "pkt_count": 2,
                "pkt_sizes": [],
                "iat_ms": [],
            }
        )


def measure(pcap: str, step: float, per_query: bool = False) -> tuple[list[dict], list[dict]]:
    ct = CoverTrace()
    rows: list[dict] = []
    flags: list[dict] = []
    start = None
    next_mark = 0.0
    labels_since: list[float] = []
    source = ReplaySource(pcap).flows()
    if per_query:
        source = (f for flow in source for f in split_per_query(flow))
    for flow in source:
        start = start or flow.start_ts
        t = (flow.end_ts - start).total_seconds()
        for q in flow.dns_queries:
            label = q.qname.split(".")[0]
            if label:
                labels_since.append(shannon_entropy(label))
        d = ct.analyze(flow)
        if d is not None:
            flags.append({"t": round(t, 1), "score": d.score, "label": d.label})
        if t >= next_mark:
            rows.append(
                {
                    "t_seconds": round(t, 1),
                    "learned_limit": round(ct._baseline.threshold, 3),
                    "labels_learned": ct._baseline.total_count,
                    "mean_label_entropy": round(sum(labels_since) / len(labels_since), 3)
                    if labels_since
                    else "",
                }
            )
            labels_since = []
            next_mark = t + step
    return rows, flags


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--step", type=float, default=15.0)
    ap.add_argument("--per-query", action="store_true", help="one flow per query")
    ap.add_argument("--out", default=None, help="write the table as CSV here")
    args = ap.parse_args()
    rows, flags = measure(args.pcap, args.step, args.per_query)
    w = csv.DictWriter(sys.stdout, fieldnames=list(rows[0]), lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    if args.out:
        with Path(args.out).open("w", newline="") as f:
            cw = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
            cw.writeheader()
            cw.writerows(rows)
    print("flags:", flags or "none")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
