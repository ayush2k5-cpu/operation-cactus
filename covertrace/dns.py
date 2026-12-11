"""CoverTrace DNS subdomain entropy detector.

Each tunnel query is its own flow (new source port), so labels are aggregated per entity
over a sliding window. Static threshold for now; the adaptive Baseline threshold is a
later issue.
"""

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta

from contracts.models import Detection, Entity, FlowRecord
from covertrace.entropy import shannon_entropy

HEX_CHARS = frozenset("0123456789abcdefABCDEF")
HEX_MAX_ENTROPY = 4.0  # bits per character, 16 symbols


@dataclass
class DnsEntropyConfig:
    window_seconds: float = 60.0
    entropy_threshold: float = 3.5
    min_queries: int = 20
    score_span: float = 1.5
    hex_min_label_len: int = 24
    hex_min_ratio: float = 0.8
    address_qtypes: tuple[str, ...] = ("A", "AAAA")
    address_max_ratio: float = 0.5


class DnsEntropyDetector:
    """Flags an entity whose recent subdomain labels have high mean entropy.

    Emits one Detection per entity, the first time it crosses the threshold.
    """

    def __init__(self, config: DnsEntropyConfig | None = None):
        self.config = config or DnsEntropyConfig()
        self._window = timedelta(seconds=self.config.window_seconds)
        self._labels: dict[tuple[str, str], deque[tuple[datetime, str, str]]] = defaultdict(deque)
        self._flagged: set[tuple[str, str]] = set()
        self._count = 0

    def reset_entity(self, key: tuple[str, str]) -> None:
        self._flagged.discard(key)
        self._labels.pop(key, None)

    def analyze(self, flow: FlowRecord) -> Detection | None:
        if not flow.dns_queries:
            return None
        key = (flow.src_ip, flow.dst_ip)
        labels = self._labels[key]
        for query in flow.dns_queries:
            labels.append((query.ts, query.qname.split(".")[0], query.qtype.upper()))
        newest = flow.dns_queries[-1].ts
        while newest - labels[0][0] > self._window:
            labels.popleft()
        if len(labels) < self.config.min_queries:
            return None
        if key in self._flagged:
            return None
        texts = [label for _, label, _ in labels if label]
        if not texts:
            return None
        entropy = sum(shannon_entropy(t) for t in texts) / len(texts)
        # hex cannot pass 4.0 bits, so long distinct hex names are scored against that
        # maximum and not against the (possibly learned) general limit
        long_hex = [
            t for t in texts if len(t) >= self.config.hex_min_label_len and HEX_CHARS.issuperset(t)
        ]
        ratio = self.config.hex_min_ratio
        # CDN hash names are asked as A or AAAA; tunnels use TXT, CNAME, MX or NULL
        address = sum(1 for _, _, qtype in labels if qtype in self.config.address_qtypes)
        mostly_addresses = address > self.config.address_max_ratio * len(labels)
        if (
            not mostly_addresses
            and len(long_hex) >= ratio * len(texts)
            and len({t.lower() for t in long_hex}) >= ratio * len(long_hex)
        ):
            hex_entropy = sum(map(shannon_entropy, long_hex)) / len(long_hex)
            score = min(1.0, hex_entropy / HEX_MAX_ENTROPY)
            label, threshold = "dns-hex-entropy", 0.0
        elif entropy > self.config.entropy_threshold:
            excess = (entropy - self.config.entropy_threshold) / self.config.score_span
            score = min(1.0, 0.5 + 0.5 * excess)
            label, threshold = "dns-high-entropy", self.config.entropy_threshold
        else:
            return None
        if score < 0.5:
            return None
        self._flagged.add(key)
        self._count += 1
        return Detection(
            detection_id=f"covertrace-{self._count:04d}",
            source="covertrace",
            flow_id=flow.flow_id,
            entity=Entity(src_ip=flow.src_ip, dst_ip=flow.dst_ip),
            ts=newest,
            score=score,
            label=label,
            features={
                "entropy": entropy,
                "query_count": float(len(labels)),
                "mean_label_len": sum(len(t) for t in texts) / len(texts),
            },
            threshold_used=threshold,
        )
