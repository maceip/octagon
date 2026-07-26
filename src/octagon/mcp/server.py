"""Minimal stdio MCP-like tool server (JSON-RPC subset) for Octagon tools.

This avoids a hard dependency on the MCP SDK while still providing an agent-facing
tool surface. When `mcp` is installed, prefer integrating with the official SDK later.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from typing import Any

from octagon.adapters.aig.client import AigAdapter
from octagon.adapters.guardrails.runtime import GuardrailsAdapter
from octagon.adapters.ocr.client import OcrAdapter
from octagon.gym.runner import GymRunner

ToolFn = Callable[[dict[str, Any]], Any]


def _tools() -> dict[str, ToolFn]:
    def detect_code(args: dict[str, Any]) -> Any:
        findings = OcrAdapter().scan(args.get("path", "."))
        return [f.model_dump(mode="json") for f in findings]

    def detect_mcp(args: dict[str, Any]) -> Any:
        return AigAdapter().create_task("mcp_scan", args)

    def defend_generate(args: dict[str, Any]) -> Any:
        result = GuardrailsAdapter().generate(args["message"])
        return {
            "blocked": result["blocked"],
            "response": result["response"],
            "findings": [f.model_dump(mode="json") for f in result["findings"]],
        }

    def gym_run(args: dict[str, Any]) -> Any:
        return GymRunner().run_vulngym(
            detector=args.get("detector", "ocr"),
            limit=int(args.get("limit", 3)),
        )

    return {
        "detect_code": detect_code,
        "detect_mcp": detect_mcp,
        "defend_generate": defend_generate,
        "gym_run": gym_run,
    }


def build_server() -> dict[str, ToolFn]:
    return _tools()


def main() -> None:
    tools = build_server()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        method = req.get("method")
        req_id = req.get("id")
        if method == "tools/list":
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {"name": name, "description": f"Octagon tool {name}"} for name in tools
                    ]
                },
            }
        elif method == "tools/call":
            params = req.get("params") or {}
            name = params.get("name")
            args = params.get("arguments") or {}
            if name not in tools:
                resp = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {name}"},
                }
            else:
                try:
                    result = tools[name](args)
                    resp = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"content": [{"type": "text", "text": json.dumps(result, default=str)}]},
                    }
                except Exception as exc:  # noqa: BLE001
                    resp = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32000, "message": str(exc)},
                    }
        else:
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown method: {method}"},
            }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
