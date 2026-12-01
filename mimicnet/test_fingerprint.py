"""Tests for ticket #59: banner and timing variation.

Checks that seeded banner selection produces different banners for different seeds,
the same banner for the same seed, and that a banner-grab probe gets a banner from
the configured list. Delay range wiring is verified structurally.
"""

import json
from datetime import UTC, datetime

from contracts.models import Alert, Entity
from mimicnet.honeypot import Settings, engage, play
from mimicnet.shell import BANNERS, SshLikeShell, pick_banner


def test_different_seeds_different_banners():
    """Two sessions with different seeds show different banners."""
    banners = [pick_banner(s) for s in range(10)]
    unique = set(banners)
    assert len(unique) >= 2, "Expected at least 2 different banners across 10 seeds"


def test_same_seed_same_banner():
    """The same seed always gives the same banner."""
    for seed in [0, 1, 42, 99, 12345]:
        assert pick_banner(seed) == pick_banner(seed)


def test_banner_grab_probe():
    """A banner-grab probe (connect then disconnect) gets a banner from the list.

    This is the defended probe: the banner varies per seed, so a simple string
    comparison cannot fingerprint the honeypot across sessions.
    """
    seen = set()
    for seed in range(10):
        banner = pick_banner(seed)
        assert banner in BANNERS
        shell = SshLikeShell("192.0.2.9", banner=banner)
        returned = shell.connect()
        assert returned == banner
        assert shell.events[0]["data"]["banner"] == banner
        seen.add(banner)
    assert len(seen) >= 2, "Probe should see varying banners across seeds"


def test_play_uses_seeded_banner():
    """play() with an explicit seed produces a session with the seeded banner."""
    settings = Settings(banner_seed=42)
    session = play("alert-1", settings=settings)
    expected = pick_banner(42)
    assert session.events[0].data["banner"] == expected
    assert expected in BANNERS


def test_play_different_seeds_different_banners():
    """Two play() calls with different seeds give sessions with different banners."""
    banners = set()
    for seed in range(10):
        session = play("alert-1", settings=Settings(banner_seed=seed))
        banners.add(session.events[0].data["banner"])
    assert len(banners) >= 2


def test_delay_range_wired():
    """The shell receives and stores the delay range from its constructor."""
    shell = SshLikeShell("192.0.2.9", delay_range=(0.1, 0.2), seed=1)
    assert shell.delay_range == (0.1, 0.2)


def test_zero_delay_default():
    """Default delay range is (0, 0) so existing tests are not slowed."""
    shell = SshLikeShell("192.0.2.9")
    assert shell.delay_range == (0.0, 0.0)


ALERT = Alert(
    alert_id="alert-fp-1",
    entity=Entity(src_ip="10.0.2.20", dst_ip="10.0.2.53"),
    detection_ids=["d1", "d2"],
    severity="high",
    ts=datetime(2026, 12, 1, tzinfo=UTC),
    status="open",
)


class _FakeContainer:
    id = "fake-fp"

    def __init__(self):
        self.removed = False

    def start(self):
        pass

    def wait(self, timeout):
        return {"StatusCode": 0}

    def logs(self, stdout=True, stderr=False):
        events = SshLikeShell("192.0.2.50").run(["whoami", "exit"])
        return "\n".join(json.dumps(e) for e in events).encode()

    def remove(self, force=False):
        self.removed = True


class _FakeClient:
    def __init__(self):
        self.containers = self
        self.opts = {}

    def create(self, image, command, **opts):
        self.opts = opts
        return _FakeContainer()


def test_engage_passes_banner_and_delay_env_vars():
    """engage() sends GKMKB_BANNER_SEED, GKMKB_DELAY_MIN, GKMKB_DELAY_MAX to the container."""
    client = _FakeClient()
    settings = Settings(banner_seed=7, delay_min_s=0.05, delay_max_s=0.3)
    engage(ALERT, settings=settings, client=client)
    env = client.opts["environment"]
    assert env["GKMKB_BANNER_SEED"] == "7"
    assert env["GKMKB_DELAY_MIN"] == "0.05"
    assert env["GKMKB_DELAY_MAX"] == "0.3"
