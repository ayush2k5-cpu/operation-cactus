"""CoverTrace entry point: one flow in, one combined Detection per Entity or nothing out.

Checkers are small detectors with `analyze(flow)`. The combined Detection takes the
highest checker score and the label of the checker that produced it, and merges the
features of the checkers that fired.
"""

import tomllib
from dataclasses import dataclass, field, fields
from datetime import datetime, timedelta
from pathlib import Path

from contracts.models import Detection, Entity, FlowRecord, Rule
from covertrace.baseline import Baseline, BaselineConfig
from covertrace.dns import DnsEntropyConfig, DnsEntropyDetector
from covertrace.dns_shape import DnsShapeChecker, DnsShapeConfig
from covertrace.entropy import shannon_entropy
from covertrace.icmp_timing import IcmpTimingChecker, IcmpTimingConfig

SETTINGS_PATH = Path(__file__).with_name("settings.toml")


@dataclass
class CoverTraceConfig:
    window_seconds: float = 60.0
    entropy_threshold: float = 3.5
    min_queries: int = 20
    score_span: float = 1.5
    skip_suffixes: list[str] = field(default_factory=list)
    episode_raise_score: float = 0.7
    shape_min_name_len: int = 50
    shape_txt_null_ratio: float = 0.5
    shape_burst_count: int = 20
    shape_burst_seconds: float = 10.0
    shape_long_min_entropy: float = 4.1
    icmp_min_pings: int = 20
    icmp_num_bins: int = 10
    icmp_chi_square_threshold: float = 30.0
    baseline_window_minutes: float = 15.0
    baseline_floor: float = 3.0
    baseline_sigma: float = 3.0
    baseline_min_labels: int = 50
    icmp_exact_cv: float = 0.0005
    icmp_min_cv: float = 0.1
    hex_min_label_len: int = 24
    hex_min_ratio: float = 0.8
    address_qtypes: tuple[str, ...] = ("A", "AAAA")
    address_max_ratio: float = 0.5


def load_config(path: str | Path = SETTINGS_PATH) -> CoverTraceConfig:
    """Defaults from code, overridden by any known key in the settings file."""
    path = Path(path)
    if not path.exists():
        return CoverTraceConfig()
    known = {f.name for f in fields(CoverTraceConfig)}
    values = tomllib.loads(path.read_text(encoding="utf-8"))
    return CoverTraceConfig(**{k: v for k, v in values.items() if k in known})


def _matches_rule(rule: Rule, flow: FlowRecord) -> bool:
    if not rule.match or rule.match.keys() - {"qname_suffix", "src_ip"}:
        return False
    if "qname_suffix" in rule.match:
        suffix = str(rule.match["qname_suffix"]).strip(".").lower()
        matched = False
        for q in flow.dns_queries:
            qn = q.qname.strip(".").lower()
            if qn == suffix or qn.endswith("." + suffix):
                matched = True
                break
        if not matched:
            return False

    if "src_ip" in rule.match:
        if flow.src_ip != str(rule.match["src_ip"]):
            return False

    return True


class CoverTrace:
    def __init__(
        self,
        config: CoverTraceConfig | None = None,
        rules: list[Rule] | None = None,
    ):
        self.config = config or load_config()
        c = self.config
        self._window = timedelta(seconds=c.window_seconds)
        entropy_detector = DnsEntropyDetector(
            DnsEntropyConfig(
                window_seconds=c.window_seconds,
                entropy_threshold=c.entropy_threshold,
                min_queries=c.min_queries,
                score_span=c.score_span,
                hex_min_label_len=c.hex_min_label_len,
                hex_min_ratio=c.hex_min_ratio,
                address_qtypes=c.address_qtypes,
                address_max_ratio=c.address_max_ratio,
            )
        )
        self._entropy_detector = entropy_detector
        self._checkers = [
            entropy_detector,
            DnsShapeChecker(
                DnsShapeConfig(
                    window_seconds=c.window_seconds,
                    min_queries=c.min_queries,
                    min_name_len=c.shape_min_name_len,
                    txt_null_ratio=c.shape_txt_null_ratio,
                    burst_count=c.shape_burst_count,
                    burst_seconds=c.shape_burst_seconds,
                    long_min_entropy=c.shape_long_min_entropy,
                )
            ),
            IcmpTimingChecker(
                IcmpTimingConfig(
                    window_seconds=c.window_seconds,
                    min_pings=c.icmp_min_pings,
                    num_bins=c.icmp_num_bins,
                    chi_square_threshold=c.icmp_chi_square_threshold,
                    icmp_exact_cv=c.icmp_exact_cv,
                    icmp_min_cv=c.icmp_min_cv,
                )
            ),
        ]
        self._baseline = Baseline(
            BaselineConfig(
                window_minutes=c.baseline_window_minutes,
                floor=c.baseline_floor,
                sigma=c.baseline_sigma,
                min_labels=c.baseline_min_labels,
                static_threshold=c.entropy_threshold,
            )
        )
        self._flagged: dict[tuple[str, str], datetime] = {}
        self._last_seen: dict[tuple[str, str], datetime] = {}
        self._episode_score: dict[tuple[str, str], float] = {}
        self._count = 0
        self._rules: list[Rule] = []
        self._skip_suffixes = [s.strip(".").lower() for s in c.skip_suffixes]
        if rules:
            self.load_rules(rules)

    def load_rules(self, rules: list[Rule]) -> None:
        self._rules = [r for r in rules if r.target == "covertrace" and r.status == "active"]

    def _is_skipped(self, flow: FlowRecord) -> bool:
        if not self._skip_suffixes or not flow.dns_queries:
            return False
        for q in flow.dns_queries:
            qn = q.qname.strip(".").lower()
            if not any(qn == s or qn.endswith("." + s) for s in self._skip_suffixes):
                return False
        return True

    def _check_episode(self, key: tuple[str, str], now: datetime) -> bool:
        """Return True if Entity is in a flagged episode (should be suppressed)."""
        if key not in self._flagged:
            return False
        flag_time = self._flagged[key]
        last_seen = self._last_seen.get(key, flag_time)
        if now - last_seen >= self._window:
            del self._flagged[key]
            for checker in self._checkers:
                checker.reset_entity(key)
            return False
        return True

    def analyze(self, flow: FlowRecord) -> Detection | None:
        key = (flow.src_ip, flow.dst_ip)
        now = flow.end_ts
        skipped = self._is_skipped(flow)
        update_seen = (flow.dns_queries and not skipped) or bool(flow.icmp_ts)

        in_episode = self._check_episode(key, now)
        # a flag below the raise score may be replaced once by one at or above it
        weak = in_episode and self._episode_score[key] < self.config.episode_raise_score
        if in_episode and not weak:
            if update_seen:
                self._last_seen[key] = now
            return None

        if update_seen:
            self._last_seen[key] = now

        for rule in self._rules:
            if _matches_rule(rule, flow):
                self._flagged[key] = now
                self._episode_score[key] = 1.0
                self._count += 1
                return Detection(
                    detection_id=f"covertrace-{self._count:04d}",
                    source="covertrace",
                    flow_id=flow.flow_id,
                    entity=Entity(src_ip=flow.src_ip, dst_ip=flow.dst_ip),
                    ts=now,
                    score=1.0,
                    label=f"rule:{rule.rule_id}",
                    features={"rule_hit": 1.0},
                    threshold_used=self.config.entropy_threshold,
                )

        if skipped:
            return None

        # judged against what was learned before this flow, so traffic cannot set its own limit
        self._entropy_detector.config.entropy_threshold = self._baseline.threshold
        if weak:
            for checker in self._checkers:
                checker._flagged.discard(key)

        found = [d for checker in self._checkers if (d := checker.analyze(flow)) is not None]
        if not found:
            if not weak:
                self._learn(flow, now)
            return None
        best = max(found, key=lambda d: d.score)
        if weak and best.score < self.config.episode_raise_score:
            return None
        self._flagged[key] = now
        self._episode_score[key] = best.score
        self._count += 1
        features: dict[str, float] = {}
        for d in found:
            features.update(d.features)
        return best.model_copy(
            update={"detection_id": f"covertrace-{self._count:04d}", "features": features}
        )

    def _learn(self, flow: FlowRecord, now: datetime) -> None:
        for q in flow.dns_queries:
            label = q.qname.split(".")[0]
            if label:
                self._baseline.update(now, shannon_entropy(label))
