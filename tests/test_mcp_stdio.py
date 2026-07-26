import json
import subprocess
import sys


def test_mcp_stdio_tools_list():
    proc = subprocess.run(
        [sys.executable, "-m", "octagon.mcp.server"],
        input=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n",
        text=True,
        capture_output=True,
        check=True,
        timeout=30,
    )
    resp = json.loads(proc.stdout.strip().splitlines()[-1])
    names = {t["name"] for t in resp["result"]["tools"]}
    assert {"detect_code", "detect_mcp", "defend_generate", "gym_run"} <= names
