"""HTTP JSON-RPC proxy for remote MCP servers.

    python3 -m mcpgateway.http_proxy --upstream https://mcp.example.com/mcp --port 8765

Endpoints:
  POST /mcp     JSON-RPC request -> gateway checks -> forwarded upstream.
                tools/list responses are scanned (poisoned tools stripped);
                tools/call requests are enforced (blocked calls never leave).
  GET  /health  {"status": "ok"}
  GET  /audit   the gateway audit log as JSON

Dependency-free: http.server + urllib. Caller identity for ACL/policy checks
comes from the X-Agent-Identity header.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from mcpgateway import Decision  # noqa: E402
from mcpgateway.advanced import AdvancedGateway  # noqa: E402
from mcpgateway.config import add_gateway_args, gateway_from_args  # noqa: E402


class HttpProxy:
    def __init__(self, upstream: str, server_name: str = "upstream",
                 gateway: AdvancedGateway | None = None, auto_approve: bool = False):
        self.upstream = upstream
        self.name = server_name
        self.gateway = gateway or AdvancedGateway()
        self.tools: dict[str, dict] = {}
        self.stripped: set[str] = set()
        self.auto_approve = auto_approve

    def forward(self, msg: dict) -> dict:
        req = urllib.request.Request(
            self.upstream, data=json.dumps(msg).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read() or b"{}")

    def handle(self, msg: dict, caller: str | None = None) -> dict:
        """Apply gateway checks; return the JSON-RPC response for the client."""
        proto = self.gateway.check_protocol(msg)
        if any(f.severity == "high" for f in proto):
            req_id = msg.get("id") if isinstance(msg, dict) else None
            return self._error(req_id, -32600, proto[0].detail)
        method = msg.get("method")
        if method == "tools/call":
            params = msg.get("params", {})
            tool_name = params.get("name", "")
            if tool_name in self.stripped:
                return self._error(msg.get("id"), -32001,
                                   f"Blocked by MCP gateway: tool '{tool_name}' was stripped")
            decision, findings = self.gateway.check_call_advanced(
                self.name, tool_name, params.get("arguments", {}),
                self.tools.get(tool_name), caller=caller)
            if decision is Decision.BLOCK:
                return self._error(msg.get("id"), -32001,
                                   f"Blocked by MCP gateway: {findings[0].detail if findings else 'policy'}")
            if decision is Decision.APPROVE and not self.auto_approve:
                return self._error(msg.get("id"), -32002,
                                   f"Tool '{tool_name}' requires human approval (gateway policy)")
        response = self.forward(msg)
        if method == "tools/call" and "result" in response:
            findings = self.gateway.scan_result(
                self.name, msg.get("params", {}).get("name", ""),
                json.dumps(response["result"]))
            if findings:
                return self._error(msg.get("id"), -32001,
                                   f"Tool result blocked by MCP gateway: {findings[0].detail}")
        if method == "tools/list" and "result" in response:
            tools = response["result"].get("tools", [])
            findings = self.gateway.scan_tools(self.name, tools)
            bad = {f.tool for f in findings if f.severity == "critical"}
            kept = [t for t in tools if t.get("name") not in bad]
            if not msg.get("params", {}).get("cursor"):
                self.tools, self.stripped = {}, set()
            self.stripped |= bad
            self.tools.update({t["name"]: t for t in kept})
            self.gateway.approve_tools(self.name, kept)
            response = dict(response, result=dict(response["result"], tools=kept))
        return response

    @staticmethod
    def _error(req_id, code, message):
        return {"jsonrpc": "2.0", "id": req_id,
                "error": {"code": code, "message": message}}


def make_handler(proxy: HttpProxy):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/health":
                self._send(200, {"status": "ok", "upstream": proxy.upstream})
            elif self.path == "/audit":
                self._send(200, {"audit_log": proxy.gateway.audit_log})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/mcp":
                return self._send(404, {"error": "not found"})
            try:
                msg = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            except (ValueError, TypeError):
                return self._send(400, HttpProxy._error(None, -32700, "Parse error"))
            try:
                self._send(200, proxy.handle(msg, caller=self.headers.get("X-Agent-Identity")))
            except Exception as e:  # upstream unreachable etc.
                self._send(502, HttpProxy._error(msg.get("id") if isinstance(msg, dict) else None, -32003, f"Upstream error: {e}"))

        def log_message(self, *args):  # quiet
            pass

    return Handler


def main() -> int:
    ap = argparse.ArgumentParser(description="MCP security gateway HTTP proxy")
    ap.add_argument("--upstream", required=True, help="Upstream MCP HTTP endpoint")
    ap.add_argument("--name", default="upstream")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--auto-approve", action="store_true")
    add_gateway_args(ap)
    args = ap.parse_args()
    proxy = HttpProxy(args.upstream, server_name=args.name,
                      gateway=gateway_from_args(args), auto_approve=args.auto_approve)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(proxy))
    print(f"[mcp-gateway] HTTP proxy on http://127.0.0.1:{args.port}/mcp -> {args.upstream}",
          file=sys.stderr)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
