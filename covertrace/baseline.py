"""Adaptive DNS entropy baseline for the whole network.

Keeps a rolling mean and standard deviation of subdomain-label entropy over a
configurable window (default 15 minutes). The adaptive threshold is the larger
of a safe floor and mean plus N standard deviations. Until enough labels have
been seen, the static threshold applies.
"""

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta


@dataclass
class BaselineConfig:
    window_minutes: float = 15.0
    floor: float = 3.0
    sigma: float = 3.0
    min_labels: int = 50
    static_threshold: float = 3.5


class Baseline:

    def __init__(self, config: BaselineConfig | None = None):
        self.config = config or BaselineConfig()
        self._window = timedelta(minutes=self.config.window_minutes)
        self._entries: deque[tuple[datetime, float]] = deque()
        self._total_count = 0

    def update(self, ts: datetime, entropy: float) -> None:
        self._entries.append((ts, entropy))
        self._total_count += 1
        while self._entries and ts - self._entries[0][0] > self._window:
            self._entries.popleft()

    @property
    def threshold(self) -> float:
        if self._total_count < self.config.min_labels:
            return self.config.static_threshold
        n = len(self._entries)
        if n < 2:
            return self.config.static_threshold
        values = [e for _, e in self._entries]
        mean = sum(values) / n
        variance = sum((v - mean) ** 2 for v in values) / n
        std = variance ** 0.5
        adaptive = mean + self.config.sigma * std
        return max(self.config.floor, adaptive)

    @property
    def total_count(self) -> int:
        return self._total_count
