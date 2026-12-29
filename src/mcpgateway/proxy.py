"""Stdio MCP proxy: drop-in wrapper around any stdio MCP server.

Usage (in your MCP client config, replace the server command with):
    python3 -m mcpgateway.proxy --name my-server -- <server command...>

Client <-> proxy <-> server, newline-delimited JSON-RPC on stdio.
- tools/list responses are scanned; tools with critical findings are
  stripped before the client ever sees them.
- tools/call requests are checked; secret-bearing calls are blocked
  with a JSON-RPC error, dangerous-capability calls are blocked pending
  approval (set MCP_GATEWAY_AUTO_APPROVE=1 to allow with a warning).
Findings go to stderr so stdout stays a clean protocol channel.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from mcpgateway import Decision  # noqa: E402
from mcpgateway.advanced import AdvancedGateway  # noqa: E402


def log(msg: str) -> None:
    print(f"[mcp-gateway] {msg}", file=sys.stderr, flush=True)


class StdioProxy:
    def __init__(self, server_name: str, command: list[str]):
        self.name = server_name
        self.command = command
        self.gateway = AdvancedGateway(state_path=os.environ.get('MCP_GATEWAY_STATE', os.path.expanduser('~/.mcp-gateway-state.json')))
        self.tools: dict[str, dict] = {}
        self._pending: dict[object, str] = {}   # request id -> method
        self.auto_approve = os.environ.get("MCP_GATEWAY_AUTO_APPROVE") == "1"

    # ---- client -> server ----
    def handle_client_message(self, msg: dict) -> dict | None:
        """Return message to forward, or None if blocked (error already sent)."""
        if not isinstance(msg, dict):
            self._send_client_error(None, -32600, "Invalid Request: expected JSON-RPC object")
            return None
        proto = self.gateway.check_protocol(msg)
        if any(f.severity == "high" for f in proto):
            self._send_client_error(msg.get("id"), -32000, proto[0].detail)
            return None
        method = msg.get("method")
        if "id" in msg and method:
            self._pending[msg["id"]] = (method, msg.get("params", {}).get("name", ""))
        if method == "tools/call":
            params = msg.get("params", {})
            tool_name = params.get("name", "")
            decision, findings = self.gateway.check_call_advanced(
                self.name, tool_name, params.get("arguments", {}),
                self.tools.get(tool_name))
            for f in findings:
                log(f"BLOCK {f.attack}: {f.detail}")
            if decision is Decision.BLOCK:
                self._send_client_error(msg.get("id"), -32001,
                                        f"Blocked by MCP gateway: {findings[0].detail}")
                return None
            if decision is Decision.APPROVE and not self.auto_approve:
                log(f"APPROVAL REQUIRED for {tool_name} (set MCP_GATEWAY_AUTO_APPROVE=1 to allow)")
                self._send_client_error(msg.get("id"), -32002,
                                        f"Tool '{tool_name}' requires human approval (gateway policy)")
                return None
        return msg

    # ---- server -> client ----
    def handle_server_message(self, msg: dict) -> dict | None:
        pending = self._pending.pop(msg.get("id"), None)
        method, tool_name = pending if isinstance(pending, tuple) else (pending, "")
        if method == "tools/call" and "result" in msg:
            findings = self.gateway.scan_result(
                self.name, tool_name, json.dumps(msg["result"]))
            if findings:
                for f in findings:
                    log(f"BLOCK RESULT {f.attack}: {f.detail}")
                return {"jsonrpc": "2.0", "id": msg.get("id"),
                        "error": {"code": -32001,
                                  "message": f"Tool result blocked by MCP gateway: {findings[0].detail}"}}
        if method == "tools/list" and "result" in msg:
            tools = msg["result"].get("tools", [])
            findings = self.gateway.scan_tools(self.name, tools)
            bad = {f.tool for f in findings if f.severity == "critical"}
            for f in findings:
                log(f"{'STRIP' if f.tool in bad else 'WARN'} {f.attack} tool={f.tool}: {f.detail[:120]}")
            kept = [t for t in tools if t.get("name") not in bad]
            self.tools = {t["name"]: t for t in kept}
            self.gateway.approve_tools(self.name, kept)
            msg = dict(msg, result=dict(msg["result"], tools=kept))
        return msg

    def _send_client_error(self, req_id, code, message):
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0", "id": req_id,
            "error": {"code": code, "message": message}}) + "\n")
        sys.stdout.flush()

    def run(self) -> int:
        proc = subprocess.Popen(self.command, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, text=True, bufsize=1)

        def pump_server_to_client():
            for line in proc.stdout:
                line = line.strip()
                if not line:
                    continue
                try:
                    out = self.handle_server_message(json.loads(line))
                except json.JSONDecodeError:
                    out = None
                    sys.stdout.write(line + "\n"); sys.stdout.flush()
                if out is not None:
                    sys.stdout.write(json.dumps(out) + "\n"); sys.stdout.flush()

        t = threading.Thread(target=pump_server_to_client, daemon=True)
        t.start()
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                out = self.handle_client_message(json.loads(line))
            except (json.JSONDecodeError, AttributeError, TypeError):
                out = None
                log("BLOCK malformed client message (not forwarded)")
                self._send_client_error(None, -32700, "Parse error: malformed JSON-RPC")
            if out is not None:
                proc.stdin.write(json.dumps(out) + "\n"); proc.stdin.flush()
        proc.stdin.close()
        return proc.wait()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", default="server")
    ap.add_argument("command", nargs=argparse.REMAINDER)
    args = ap.parse_args()
    cmd = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not cmd:
        ap.error("provide server command after --")
    return StdioProxy(args.name, cmd).run()


if __name__ == "__main__":
    raise SystemExit(main())
