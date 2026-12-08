from backend.gkmkb.settings import load_settings


def test_api_host_defaults_to_local_only(monkeypatch):
    monkeypatch.delenv("API_HOST", raising=False)
    assert load_settings().api_host == "127.0.0.1"


def test_api_port_defaults_and_overrides(monkeypatch):
    monkeypatch.delenv("API_PORT", raising=False)
    assert load_settings().api_port == 8000
    monkeypatch.setenv("API_PORT", "8010")
    assert load_settings().api_port == 8010


def test_api_host_from_environment(monkeypatch):
    monkeypatch.setenv("API_HOST", "0.0.0.0")
    assert load_settings().api_host == "0.0.0.0"
