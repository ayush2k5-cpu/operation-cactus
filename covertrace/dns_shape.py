"""DNS shape checker: flags tunnels that avoid random names but use long names,
unusual record types, or high query bursts.
"""

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta

from contracts.models import Detection, Entity, FlowRecord
from covertrace.entropy import shannon_entropy


@dataclass
class DnsShapeConfig:
    window_seconds: float = 60.0
    min_queries: int = 20
    min_name_len: int = 50
    txt_null_ratio: float = 0.5
    burst_count: int = 20
    burst_seconds: float = 10.0
    long_min_entropy: float = 4.1


class DnsShapeChecker:
    """Three shape rules scored independently and combined into one Detection."""

    def __init__(self, config: DnsShapeConfig | None = None):
        self.config = config or DnsShapeConfig()
        self._window = timedelta(seconds=self.config.window_seconds)
        self._queries: dict[tuple[str, str], deque[tuple[datetime, str, str]]] = defaultdict(deque)
        self._flagged: set[tuple[str, str]] = set()
        self._count = 0

    def reset_entity(self, key: tuple[str, str]) -> None:
        self._flagged.discard(key)
        self._queries.pop(key, None)

    def analyze(self, flow: FlowRecord) -> Detection | None:
        if not flow.dns_queries:
            return None
        key = (flow.src_ip, flow.dst_ip)
        if key in self._flagged:
            return None

        buf = self._queries[key]
        for q in flow.dns_queries:
            buf.append((q.ts, q.qname, q.qtype.upper()))
        newest = flow.dns_queries[-1].ts
        while buf and newest - buf[0][0] > self._window:
            buf.popleft()

        if len(buf) < self.config.min_queries:
            return None

        # a long name counts only if its first label looks like encoded data; long names made
        # of words or hex hashes stay under the entropy bar
        long_count = sum(
            1
            for _, qn, _ in buf
            if len(qn.strip(".")) >= self.config.min_name_len
            and shannon_entropy(qn.split(".")[0]) >= self.config.long_min_entropy
        )
        long_score = min(1.0, long_count / max(len(buf), 1))

        txt_null = sum(1 for _, _, qt in buf if qt in ("TXT", "NULL"))
        txt_null_frac = txt_null / len(buf)
        type_score = 1.0 if txt_null_frac > self.config.txt_null_ratio else 0.0

        burst_window = timedelta(seconds=self.config.burst_seconds)
        burst_score = 0.0
        if len(buf) >= self.config.burst_count:
            times = sorted(ts for ts, _, _ in buf)
            for i in range(len(times) - self.config.burst_count + 1):
                if times[i + self.config.burst_count - 1] - times[i] <= burst_window:
                    burst_score = 1.0
                    break

        features = {
            "shape_long_names": float(long_count),
            "shape_txt_null_frac": txt_null_frac,
            "shape_burst": burst_score,
        }

        primary_fired = sum(1 for v in [long_score, type_score] if v > 0)
        if primary_fired == 0:
            return None

        score = max(long_score, type_score)
        if burst_score > 0:
            score = min(1.0, score + 0.1)
        combined = min(1.0, 0.5 + 0.5 * (score - 0.5) / 0.5) if score > 0.5 else 0.5

        self._flagged.add(key)
        self._count += 1
        return Detection(
            detection_id=f"covertrace-shape-{self._count:04d}",
            source="covertrace",
            flow_id=flow.flow_id,
            entity=Entity(src_ip=flow.src_ip, dst_ip=flow.dst_ip),
            ts=newest,
            score=combined,
            label="dns-shape",
            features=features,
            threshold_used=0.0,
        )
