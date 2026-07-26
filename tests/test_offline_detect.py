from fastapi.testclient import TestClient

from octagon.adapters.ocr.offline import load_fixture_findings
from octagon.api.main import app
from octagon.core.settings import get_settings
from octagon.gym.runner import GymRunner


def test_offline_fixture_returns_findings():
    findings = load_fixture_findings()
    assert len(findings) >= 1
    assert any("sql" in f.title.lower() or "xss" in f.title.lower() for f in findings)


def test_api_offline_detect(monkeypatch):
    monkeypatch.setenv("OCTAGON_API_KEYS", "test-key")
    get_settings.cache_clear()
    client = TestClient(app)
    resp = client.post(
        "/v1/detect/code",
        headers={"X-API-Key": "test-key"},
        json={"path": ".", "offline_fixture": True, "sarif": True},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["count"] >= 1
    assert "sarif" in body
    get_settings.cache_clear()


def test_gym_fixture_detector_runs_without_checkout(tmp_path, monkeypatch):
    data_root = tmp_path / "vulngym"
    (data_root / "data").mkdir(parents=True)
    (data_root / "data" / "entries.jsonl").write_text(
        (
            '{"entry_id":"e1","report_id":"r1","repo_url":"https://github.com/acme/demo",'
            '"commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",'
            '"entry_point":{"file":"app.py","line":14,"code":"x"},'
            '"critical_operation":{"file":"app.py","line":14,"code":"y"}}\n'
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("VULNGYM_DATA_DIR", str(data_root))
    get_settings.cache_clear()
    runner = GymRunner()
    report = runner.run_vulngym(detector="fixture", limit=1)
    assert report["detector"] == "fixture"
    assert "aggregate" in report
    assert report["attribution"].startswith("VulnGym")
    get_settings.cache_clear()
