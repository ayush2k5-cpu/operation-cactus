"""ICMP timing chi-square checker: flags covert channels that encode data
in the gaps between pings.

Collects ping timestamps per Entity over a sliding window. After trimming gap
outliers, nearly identical gaps score as a single cluster, and ordinary jitter
stays quiet. Higher-variation gaps are tested against a uniform distribution.
"""

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta

from contracts.models import Detection, Entity, FlowRecord


@dataclass
class IcmpTimingConfig:
    window_seconds: float = 60.0
    min_pings: int = 20
    num_bins: int = 10
    chi_square_threshold: float = 30.0
    icmp_exact_cv: float = 0.0005
    icmp_min_cv: float = 0.1


class IcmpTimingChecker:
    def __init__(self, config: IcmpTimingConfig | None = None):
        self.config = config or IcmpTimingConfig()
        self._window = timedelta(seconds=self.config.window_seconds)
        self._pings: dict[tuple[str, str], deque[datetime]] = defaultdict(deque)
        self._flagged: set[tuple[str, str]] = set()
        self._count = 0

    def reset_entity(self, key: tuple[str, str]) -> None:
        self._flagged.discard(key)
        self._pings.pop(key, None)

    def analyze(self, flow: FlowRecord) -> Detection | None:
        if not flow.icmp_ts:
            return None
        key = (flow.src_ip, flow.dst_ip)
        if key in self._flagged:
            return None

        buf = self._pings[key]
        for ts in flow.icmp_ts:
            buf.append(ts)
        newest = flow.icmp_ts[-1]
        while buf and newest - buf[0] > self._window:
            buf.popleft()

        if len(buf) < self.config.min_pings:
            return None

        times = sorted(buf)
        deduped = [times[0]]
        for t in times[1:]:
            if (t - deduped[-1]).total_seconds() > 0.01:
                deduped.append(t)
        if len(deduped) < max(self.config.min_pings, 3):
            return None
        gaps = sorted((right - left).total_seconds() for left, right in zip(deduped, deduped[1:]))
        trim = len(gaps) // 10
        gaps = gaps[trim : len(gaps) - trim]
        gap_mean = sum(gaps) / len(gaps)
        gap_std = (sum((g - gap_mean) ** 2 for g in gaps) / len(gaps)) ** 0.5
        cv = gap_std / gap_mean
        if cv < self.config.icmp_exact_cv:
            chi_sq = float(len(gaps) * (self.config.num_bins - 1))
        elif cv < self.config.icmp_min_cv:
            return None
        else:
            chi_sq = self._chi_square_uniform(gaps)
        if chi_sq <= self.config.chi_square_threshold:
            return None

        self._flagged.add(key)
        self._count += 1
        excess = (chi_sq - self.config.chi_square_threshold) / (
            self.config.chi_square_threshold * 2
        )
        return Detection(
            detection_id=f"covertrace-icmp-{self._count:04d}",
            source="covertrace",
            flow_id=flow.flow_id,
            entity=Entity(src_ip=flow.src_ip, dst_ip=flow.dst_ip),
            ts=newest,
            score=min(1.0, 0.5 + 0.5 * excess),
            label="icmp-timing",
            features={
                "chi_square": chi_sq,
                "ping_count": float(len(buf)),
                "gap_mean_ms": gap_mean * 1000.0,
                "gap_std_ms": gap_std * 1000.0,
            },
            threshold_used=self.config.chi_square_threshold,
        )

    def _chi_square_uniform(self, gaps: list[float]) -> float:
        n = len(gaps)
        if n < 2:
            return 0.0
        lo, hi = min(gaps), max(gaps)
        num_bins = self.config.num_bins
        if hi - lo < 1e-9:
            return float(n * (num_bins - 1))
        bin_width = (hi - lo) / num_bins
        observed = [0] * num_bins
        for g in gaps:
            idx = min(int((g - lo) / bin_width), num_bins - 1)
            observed[idx] += 1
        expected = n / num_bins
        return sum((o - expected) ** 2 / expected for o in observed)
