# ADR 0003 — Gate correlates on entity and time window

Status: Accepted 2026-10-22 (Ayush)
Date: 2026-10-18

## Context
Flow 5-tuples differ per DNS query (source port changes), so flow IDs cannot join the two detectors.

## Decision
Entity = `(src_ip, dst_ip)`. Gate raises an Alert when both a FlowSight and a CoverTrace Detection with `score >= threshold` exist for the same entity within a 60 s window (configurable). Single-signal Detections are stored, not escalated. One open Alert per entity until closed.

## Consequences
Simple, explainable, testable with fixtures. Window and thresholds go in config and in the evaluation (gate vs single detector false positives).

## Addendum 2026-12-08 (Ayush): separate score bars

A FlowSight Detection counts at 0.6 or more. A CoverTrace Detection still needs 0.7. An Alert still needs both.

Why: on the real tuning tunnels FlowSight scores 0.60, because they pass its two timing rules and fail its packet-size rules. Packet size did not separate those tunnels from benign DNS with real answers, so the size rules were not redesigned.

Cost: FlowSight also scores benign DNS 0.70 to 1.00. It is a weak second signal, and CoverTrace does most of the work of telling tunnels from benign traffic. The report states this.
