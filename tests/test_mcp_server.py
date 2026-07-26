import json

from octagon.adapters.ocr.offline import load_fixture_findings
from octagon.mcp.server import build_server


def test_mcp_tools_registered():
    tools = build_server()
    for name in ("detect_code", "detect_mcp", "defend_generate", "gym_run"):
        assert name in tools


def test_mcp_detect_code_payload_serializable():
    tools = build_server()
    assert callable(tools["detect_code"])
    findings = load_fixture_findings()
    payload = [f.model_dump(mode="json") for f in findings]
    assert len(payload) >= 1
    json.dumps(payload)
