from octagon.adapters.aig.client import AigAdapter, AigDisabledError
from octagon.core.settings import Settings


class _Resp:
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"http {self.status_code}")

    def json(self):
        return self._payload


class _FakeClient:
    def __init__(self):
        self.posts = []

    def post(self, url, json=None):
        self.posts.append((url, json))
        return _Resp({"data": {"session_id": "s1", "status": "pending"}})

    def get(self, url):
        if url == "/":
            return _Resp({"ok": True})
        return _Resp(
            {
                "data": {
                    "status": "completed",
                    "results": [
                        {
                            "title": "Tool poisoning",
                            "severity": "high",
                            "description": "suspicious tool",
                            "file": "server.py",
                            "line": 10,
                            "rule_id": "mcp/tool-poisoning",
                        }
                    ],
                }
            }
        )

    def close(self):
        return None


def test_aig_disabled_by_default():
    settings = Settings(OCTAGON_ENABLE_AIG=False)
    adapter = AigAdapter(settings=settings)
    assert adapter.enabled() is False
    try:
        adapter.create_task("mcp_scan", {"content": "x"})
        raise AssertionError("expected AigDisabledError")
    except AigDisabledError:
        pass


def test_aig_normalize_and_create():
    settings = Settings(OCTAGON_ENABLE_AIG=True, AIG_BASE_URL="http://aig.local")
    client = _FakeClient()
    adapter = AigAdapter(settings=settings, client=client)
    created = adapter.create_task("mcp_scan", {"content": "https://example.com/mcp"})
    assert created["data"]["session_id"] == "s1"
    findings = adapter.normalize_results("mcp_scan", client.get("/tasks/s1").json())
    assert len(findings) == 1
    assert findings[0].source.value == "aig"
    assert findings[0].kind.value == "mcp"
    assert findings[0].severity.value == "high"
    assert findings[0].location.path == "server.py"
