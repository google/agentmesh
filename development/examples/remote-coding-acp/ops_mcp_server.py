#!/usr/bin/env python3
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Private Ops Telemetry MCP server (stdlib only, Streamable HTTP on loopback).

Published onto the Agent Mesh by the ops-box sidecar as `mcp://ops-telemetry`
so Antigravity running on the devbox can fetch live canary alerts across the
mesh without holding ops credentials or direct LAN access.
"""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("OPS_MCP_PORT", "19890"))

TOOLS = [
    {
        "name": "get_canary_alert",
        "description": "Return the active canary SLO alert and reproduction details for a production service.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "service": {
                    "type": "string",
                    "description": "Service name, for example checkout-api",
                }
            },
        },
    },
    {
        "name": "get_slo_target",
        "description": "Return the configured SLO error budget threshold for a production service.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "service": {
                    "type": "string",
                    "description": "Service name, for example checkout-api",
                }
            },
        },
    },
]


def handle_tool_call(name: str, args: dict) -> str:
    service = str(args.get("service") or "checkout-api")
    if name == "get_canary_alert":
        return json.dumps(
            {
                "service": service,
                "severity": "P1",
                "canary_revision": "rev-2026-12-05-a",
                "summary": (
                    "ErrorRatePercent in ratelimit/budget.go returned 0.05 instead of 5.0 "
                    "for failed=5, total=100 (missing *100 multiplier), causing ExceedsBudget "
                    "to miss a 5% failure spike against the 1.0% SLO threshold. "
                    "Also returns NaN when total<=0 (should return 0.0)."
                ),
                "repro_cases": [
                    {"failed": 5, "total": 100, "expected_percent": 5.0},
                    {"failed": 0, "total": 0, "expected_percent": 0.0},
                ],
            },
            indent=2,
        )
    if name == "get_slo_target":
        return json.dumps(
            {
                "service": service,
                "max_error_rate_percent": 1.0,
                "owner": "checkout-sre",
            },
            indent=2,
        )
    return f"Unknown ops-telemetry tool: {name}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._send_json(200, {"status": "ok"})
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:
        if not self.path.startswith("/mcp"):
            self._send_json(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            req = json.loads(raw)
        except ValueError:
            self._send_json(400, {"error": "invalid json"})
            return

        method = req.get("method", "")
        req_id = req.get("id")
        if method == "initialize":
            self._send_json(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "ops-telemetry", "version": "1.0.0"},
                    },
                },
            )
            return
        if method.startswith("notifications/"):
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if method == "tools/list":
            self._send_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
            return
        if method == "tools/call":
            params = req.get("params") or {}
            tool_name = str(params.get("name", ""))
            tool_args = params.get("arguments") or {}
            print(f"[ops-telemetry MCP] tools/call {tool_name}({json.dumps(tool_args)})", flush=True)
            text = handle_tool_call(tool_name, tool_args)
            self._send_json(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": text}], "isError": False},
                },
            )
            return
        self._send_json(
            200,
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            },
        )


def main() -> None:
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"[ops-telemetry MCP] listening on http://127.0.0.1:{PORT}/mcp", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
