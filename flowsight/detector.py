"""FlowSight entry point: one flow in, a Detection or nothing out.

Keeps a sliding window of packets per Entity and pools the packets of all its flows, so a
tunnel made of one long flow and a tunnel made of many one-packet flows look the same.
Reads only packet sizes and gaps, never DNS, ICMP or HTTP fields.

The scorer is rule-based on the four window features (small mean size, low spread, short
gaps, high burst share). No classifier exists yet and no real-traffic result exists.
"""

import math
import tomllib
from collections import defaultdict
from dataclasses import dataclass, fields
from datetime import UTC, datetime, timedelta
from pathlib import Path

from contracts.models import Detection, Entity, FlowRecord
from flowsight.features import (
    flow_avg_pkt_size_log,
    flow_burst_ratio,
    flow_iat_mean_ms,
    flow_pkt_size_variance,
)
from flowsight.settings import FLOWSIGHT_BURST_LIMIT_MS

SETTINGS_PATH = Path(__file__).with_name("settings.toml")


@dataclass
class FlowSightConfig:
    window_seconds: float = 60.0
    min_packets: int = 20
    score_cut: float = 0.5
    burst_limit_ms: float = FLOWSIGHT_BURST_LIMIT_MS
    max_mean_size: float = 150.0
    max_size_variance: float = 400.0
    max_iat_mean_ms: float = 1000.0
    min_burst_ratio: float = 0.5
    timing_weight: float = 0.6


def load_config(path: str | Path = SETTINGS_PATH) -> FlowSightConfig:
    """Defaults from code, overridden by any known key in the settings file."""
    path = Path(path)
    if not path.exists():
        return FlowSightConfig()
    known = {f.name for f in fields(FlowSightConfig)}
    values = tomllib.loads(path.read_text(encoding="utf-8"))
    return FlowSightConfig(**{k: v for k, v in values.items() if k in known})


class FlowSight:
    def __init__(self, config: FlowSightConfig | None = None):
        self.config = config or load_config()
        self._window = timedelta(seconds=self.config.window_seconds)
        self._events: dict[tuple[str, str], list[tuple[datetime, int]]] = defaultdict(list)
        self._flagged: set[tuple[str, str]] = set()
        self._count = 0

    def analyze(self, flow: FlowRecord) -> Detection | None:
        updated = self._update_window(flow)
        if updated is None:
            return None
        key, quiet_reset, newest, features, pkt_count = updated
        if quiet_reset:
            self._flagged.discard(key)
        if key in self._flagged or features is None:
            return None
        score = self._score(features)
        if score < self.config.score_cut:
            return None
        self._flagged.add(key)
        self._count += 1
        return Detection(
            detection_id=f"flowsight-{self._count:04d}",
            source="flowsight",
            flow_id=flow.flow_id,
            entity=Entity(src_ip=flow.src_ip, dst_ip=flow.dst_ip),
            ts=newest,
            score=score,
            label="rule-small-regular-packets",
            features={**features, "packet_count": float(pkt_count)},
            threshold_used=self.config.score_cut,
        )

    def window_features(self, flow: FlowRecord) -> dict[str, float] | None:
        """Update per-Entity window for *flow* and return the 4 features, or None if < min_packets.

        Uses the exact same packet timestamp reconstruction, quiet-window reset, and
        sliding-window trimming as ``analyze`` without Episode suppression, so dataset
        building matches live replay.
        """
        updated = self._update_window(flow)
        if updated is None:
            return None
        _, _, _, features, _ = updated
        return features

    def _update_window(
        self, flow: FlowRecord
    ) -> tuple[tuple[str, str], bool, datetime, dict[str, float] | None, int] | None:
        key = (flow.src_ip, flow.dst_ip)
        new = self._packet_times(flow)
        if not new:
            return None
        events = self._events[key]
        quiet_reset = False
        # a full quiet window ends the episode
        if events and new[0][0] - max(t for t, _ in events) >= self._window:
            events.clear()
            quiet_reset = True
        events.extend(new)
        events.sort(key=lambda e: e[0])
        newest = events[-1][0]
        events[:] = [(t, size) for t, size in events if newest - t <= self._window]
        if len(events) < max(self.config.min_packets, 2):
            return key, quiet_reset, newest, None, len(events)
        sizes = [size for _, size in events]
        iat_ms = [
            (b[0] - a[0]).total_seconds() * 1000 for a, b in zip(events, events[1:], strict=False)
        ]
        features = {
            "flow_avg_pkt_size_log": flow_avg_pkt_size_log(sizes),
            "flow_pkt_size_variance": flow_pkt_size_variance(sizes),
            "flow_iat_mean_ms": flow_iat_mean_ms(iat_ms),
            "flow_burst_ratio": flow_burst_ratio(iat_ms, self.config.burst_limit_ms),
        }
        return key, quiet_reset, newest, features, len(events)

    @staticmethod
    def _packet_times(flow: FlowRecord) -> list[tuple[datetime, int]]:
        """Rebuild per-packet times from the flow start and its gaps."""
        ts = flow.start_ts.astimezone(UTC)
        out = []
        for i, size in enumerate(flow.pkt_sizes):
            if i > 0 and i - 1 < len(flow.iat_ms):
                ts = ts + timedelta(milliseconds=flow.iat_ms[i - 1])
            out.append((ts, size))
        return out

    def _score(self, features: dict[str, float]) -> float:
        """Weighted share of rules met: two shape rules and two timing rules, 0 to 1."""
        c = self.config
        shape = [
            features["flow_avg_pkt_size_log"] <= math.log(c.max_mean_size),
            features["flow_pkt_size_variance"] <= c.max_size_variance,
        ]
        timing = [
            features["flow_iat_mean_ms"] <= c.max_iat_mean_ms,
            features["flow_burst_ratio"] >= c.min_burst_ratio,
        ]
        return (1 - c.timing_weight) * sum(shape) / 2 + c.timing_weight * sum(timing) / 2
