"""FlowSight entry point: one flow in, a Detection or nothing out.

Keeps a sliding window of packets per Entity and pools the packets of all its flows, so a
tunnel made of one long flow and a tunnel made of many one-packet flows look the same.
Reads only packet sizes and gaps, never DNS, ICMP or HTTP fields.

Uses the rule-based scorer by default (``model_path = None``). When ``model_path`` is set
(e.g. via ``settings.toml``), loads the trained Logistic Regression JSON model and scores
windows with its predicted probability; falls back to the rule-based scorer with a warning
if the configured model file is missing or unreadable.
"""

import json
import logging
import math
import tomllib
from collections import defaultdict
from dataclasses import dataclass, fields
from datetime import UTC, datetime, timedelta
from pathlib import Path

from contracts.models import Detection, Entity, FlowRecord
from flowsight.features import (
    FLOWSIGHT_FEATURE_NAMES,
    flow_avg_pkt_size_log,
    flow_burst_ratio,
    flow_iat_mean_ms,
    flow_pkt_size_variance,
)
from flowsight.settings import FLOWSIGHT_BURST_LIMIT_MS

log = logging.getLogger(__name__)

SETTINGS_PATH = Path(__file__).with_name("settings.toml")


@dataclass(frozen=True)
class FlowSightModel:
    """StandardScaler + Logistic Regression parameters loaded from JSON."""

    feature_names: tuple[str, ...]
    scaler_mean: tuple[float, ...]
    scaler_scale: tuple[float, ...]
    coef: tuple[float, ...]
    intercept: float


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
    model_path: str | None = None


def load_model(path: str | Path) -> FlowSightModel:
    """Load and validate a JSON Logistic Regression model artifact."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Model JSON root must be an object")

    feature_names = tuple(str(name) for name in raw["feature_names"])
    scaler_mean = tuple(float(v) for v in raw["scaler_mean"])
    scaler_scale = tuple(float(v) for v in raw["scaler_scale"])
    coef = tuple(float(v) for v in raw["coef"])
    intercept = float(raw["intercept"])

    n = len(feature_names)
    if n == 0 or not (len(scaler_mean) == len(scaler_scale) == len(coef) == n):
        raise ValueError("Model parameter lengths do not match feature_names")
    if not set(feature_names) <= set(FLOWSIGHT_FEATURE_NAMES):
        raise ValueError(f"Unknown features in model: {feature_names}")
    if not math.isfinite(intercept):
        raise ValueError("Model intercept must be finite")
    if any(not math.isfinite(v) for v in (*scaler_mean, *scaler_scale, *coef)):
        raise ValueError("Model parameters must be finite")
    if any(s <= 0.0 for s in scaler_scale):
        raise ValueError("scaler_scale values must be strictly positive")

    return FlowSightModel(
        feature_names=feature_names,
        scaler_mean=scaler_mean,
        scaler_scale=scaler_scale,
        coef=coef,
        intercept=intercept,
    )


def load_config(path: str | Path = SETTINGS_PATH) -> FlowSightConfig:
    """Defaults from code, overridden by any known key in the settings file."""
    path = Path(path)
    if not path.exists():
        return FlowSightConfig()
    known = {f.name for f in fields(FlowSightConfig)}
    values = tomllib.loads(path.read_text(encoding="utf-8"))
    config = FlowSightConfig(**{k: v for k, v in values.items() if k in known})
    if config.model_path:  # relative paths start at the settings file, not the working folder
        config.model_path = str(path.parent / config.model_path)
    return config


class FlowSight:
    def __init__(self, config: FlowSightConfig | None = None):
        self.config = config or load_config()
        self._window = timedelta(seconds=self.config.window_seconds)
        self._events: dict[tuple[str, str], list[tuple[datetime, int]]] = defaultdict(list)
        self._flagged: set[tuple[str, str]] = set()
        self._count = 0
        self._model = self._init_model(self.config.model_path)

    @staticmethod
    def _init_model(model_path: str | None) -> FlowSightModel | None:
        if not model_path:
            return None
        path = Path(model_path)
        try:
            return load_model(path)
        except FileNotFoundError:
            log.warning(
                "FlowSight model file not found at %s; falling back to rule scorer",
                path,
            )
        except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            log.warning(
                "Failed to load FlowSight model at %s (%s); falling back to rule scorer",
                path,
                exc,
            )
        return None

    def analyze(self, flow: FlowRecord) -> Detection | None:
        updated = self._update_window(flow)
        if updated is None:
            return None
        key, quiet_reset, newest, features, pkt_count = updated
        if quiet_reset:
            self._flagged.discard(key)
        if key in self._flagged or features is None:
            return None
        if self._model is not None:
            score = self._score_model(self._model, features)
            label = "classifier-logreg"
        else:
            score = self._score(features)
            label = "rule-small-regular-packets"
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
            label=label,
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

    @staticmethod
    def _score_model(model: FlowSightModel, features: dict[str, float]) -> float:
        """Logistic Regression predicted probability on standardized window features."""
        z = model.intercept
        for name, mean, scale, weight in zip(
            model.feature_names, model.scaler_mean, model.scaler_scale, model.coef, strict=True
        ):
            z += weight * ((features[name] - mean) / scale)
        if z >= 0.0:
            return 1.0 / (1.0 + math.exp(-z))
        ez = math.exp(z)
        return ez / (1.0 + ez)
