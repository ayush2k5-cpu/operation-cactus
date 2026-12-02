"""Tests for ticket #59: banner and timing variation.

Checks that seeded banner selection produces different banners for different seeds,
the same banner for the same seed, and that a banner-grab probe gets a banner from
the configured list. Delay range wiring is verified structurally.
"""

import json
import os
import subprocess
import sys
from datetime import UTC, datetime

import pytest

from contracts.models import Alert, Entity
from mimicnet.honeypot import Settings, engage, play
from mimicnet.shell import BANNERS, SshLikeShell, main, pick_banner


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
    """A banner-grab probe gets a banner from the list."""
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


def test_default_banner_wording(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HONEYPOT_BANNERS", raising=False)
    banners = Settings().banners
    assert banners == BANNERS
    assert len(banners) == 3
    for banner in banners:
        assert "SSH-like" in banner
        assert all(word not in banner.lower() for word in ("honeypot", "lab", "sandbox", "not ssh"))


@pytest.mark.parametrize("value", ["[]", "[", '"banner"', "[1]"])
def test_invalid_banner_setting(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("HONEYPOT_BANNERS", value)
    with pytest.raises(
        ValueError, match="HONEYPOT_BANNERS must be a non-empty JSON list of strings"
    ):
        Settings()


def test_shell_main_defaults_to_first_banner(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("GKMKB_BANNER", raising=False)
    monkeypatch.setenv("GKMKB_BANNER_SEED", "0")
    monkeypatch.setenv("GKMKB_ATTACKER", "192.0.2.9")
    monkeypatch.setenv("GKMKB_SCRIPT", '["exit"]')
    main()
    connect = json.loads(capsys.readouterr().out.splitlines()[0])
    assert connect["data"]["banner"] == BANNERS[0]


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

    def __init__(self, command: list[str], environment: dict[str, str]):
        self.command = command
        self.environment = environment
        self.removed = False

    def start(self):
        pass

    def wait(self, timeout):
        return {"StatusCode": 0}

    def logs(self, stdout=True, stderr=False):
        return subprocess.check_output(
            [sys.executable, *self.command[1:]],
            env={**os.environ, **self.environment},
        )

    def remove(self, force=False):
        self.removed = True


class _FakeClient:
    def __init__(self):
        self.containers = self
        self.opts = {}

    def create(self, image, command, **opts):
        self.opts = opts
        return _FakeContainer(command, opts["environment"])


def test_custom_banners_used_in_play_and_engage(monkeypatch: pytest.MonkeyPatch) -> None:
    banners = ["Custom SSH-like greeting", "Custom SSH-like terminal"]
    monkeypatch.setenv("HONEYPOT_BANNERS", json.dumps(banners))
    settings = Settings(banner_seed=7)
    expected = pick_banner(7, banners)

    assert play(ALERT.alert_id, settings=settings).events[0].data["banner"] == expected
    client = _FakeClient()
    session = engage(ALERT, settings=settings, client=client)
    assert client.opts["environment"]["GKMKB_BANNER"] == expected
    assert session.events[0].data["banner"] == expected


def test_engage_passes_seed_and_delay_env_vars():
    client = _FakeClient()
    settings = Settings(banner_seed=7, delay_min_s=0.05, delay_max_s=0.3)
    engage(ALERT, commands=[], settings=settings, client=client)
    env = client.opts["environment"]
    assert env["GKMKB_BANNER_SEED"] == "7"
    assert env["GKMKB_DELAY_MIN"] == "0.05"
    assert env["GKMKB_DELAY_MAX"] == "0.3"
