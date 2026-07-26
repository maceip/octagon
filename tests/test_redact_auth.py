from fastapi.testclient import TestClient

from octagon.api.main import app
from octagon.core.redact import redact_obj, redact_text


def test_redact_secrets():
    assert "***REDACTED***" in redact_text("Authorization: Bearer supersecrettokenvalue")
    obj = redact_obj({"api_key": "abc", "nested": {"token": "xyz", "ok": "fine"}})
    assert obj["api_key"] == "***REDACTED***"
    assert obj["nested"]["token"] == "***REDACTED***"
    assert obj["nested"]["ok"] == "fine"


def test_api_requires_key(monkeypatch):
    monkeypatch.setenv("OCTAGON_API_KEYS", "test-key")
    from octagon.core.settings import get_settings

    get_settings.cache_clear()
    client = TestClient(app)
    assert client.get("/healthz").status_code == 200
    assert client.get("/v1/doctor").status_code == 401
    assert client.get("/v1/doctor", headers={"X-API-Key": "test-key"}).status_code == 200
    get_settings.cache_clear()
