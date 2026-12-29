"""Stdio MCP proxy: drop-in wrapper around any stdio MCP server.

Usage (in your MCP client config, replace the server command with):
    python3 -m mcpgateway.proxy --name my-server -- <server command...>

Client <-> proxy <-> server, newline-delimited JSON-RPC on stdio.
- tools/list responses are scanned; tools with critical findings are
  stripped before the client ever sees them.
- tools/call requests are checked; secret-bearing calls are blocked
  with a JSON-RPC error. Every other call is held with an error unless the
  tool is in --safe-tools (MCP_GATEWAY_AUTO_APPROVE=1 turns holding off).
- Messages that are not a JSON object are rejected, never forwarded.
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
from mcpgateway.config import add_gateway_args, gateway_from_args  # noqa: E402


def log(msg: str) -> None:
    print(f"[mcp-gateway] {msg}", file=sys.stderr, flush=True)


class StdioProxy:
    def __init__(self, server_name: str, command: list[str],
                 gateway: AdvancedGateway | None = None):
        self.name = server_name
        self.command = command
        self.gateway = gateway or AdvancedGateway(state_path=os.environ.get('MCP_GATEWAY_STATE'))
        self.tools: dict[str, dict] = {}
        self.stripped: set[str] = set()
        self._pending: dict[object, str] = {}   # request id -> method
        self.auto_approve = os.environ.get("MCP_GATEWAY_AUTO_APPROVE") == "1"

    # ---- client -> server ----
    def handle_client_message(self, msg: dict) -> dict | None:
        """Return message to forward, or None if blocked (error already sent)."""
        proto = self.gateway.check_protocol(msg)
        if any(f.severity == "high" for f in proto):
            req_id = msg.get("id") if isinstance(msg, dict) else None
            self._send_client_error(req_id, -32600, proto[0].detail)
            return None
        method = msg.get("method")
        if "id" in msg and method:
            self._pending[msg["id"]] = (method, msg.get("params", {}).get("name", ""),
                                        bool(msg.get("params", {}).get("cursor")))
        if method == "tools/call":
            params = msg.get("params", {})
            tool_name = params.get("name", "")
            if tool_name in self.stripped:
                self._send_client_error(msg.get("id"), -32001,
                                        f"Blocked by MCP gateway: tool '{tool_name}' was stripped")
                return None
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
                log(f"APPROVAL REQUIRED for {tool_name} (add it to --safe-tools once reviewed)")
                self._send_client_error(msg.get("id"), -32002,
                                        f"Tool '{tool_name}' requires human approval (gateway policy)")
                return None
        return msg

    # ---- server -> client ----
    def handle_server_message(self, msg: dict) -> dict | None:
        if any(f.severity == "high" for f in self.gateway.check_protocol(msg)
               if "Payload exceeds" not in f.detail):
            log("DROP malformed message from server")
            return None
        pending = self._pending.pop(msg.get("id"), None)
        method, tool_name, next_page = pending or (None, "", False)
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
            if not next_page:          # a later page adds to the list, never replaces it
                self.tools, self.stripped = {}, set()
            self.stripped |= bad
            self.tools.update({t["name"]: t for t in kept})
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
                    log("DROP invalid JSON from server")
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
            except json.JSONDecodeError:
                out = None
                self._send_client_error(None, -32700, "Parse error")
            if out is not None:
                proc.stdin.write(json.dumps(out) + "\n"); proc.stdin.flush()
        proc.stdin.close()
        return proc.wait()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", default="server",
                    help="unique name for this server; approvals are stored under it")
    add_gateway_args(ap)
    ap.add_argument("command", nargs=argparse.REMAINDER)
    args = ap.parse_args()
    cmd = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not cmd:
        ap.error("provide server command after --")
    return StdioProxy(args.name, cmd, gateway_from_args(args)).run()


if __name__ == "__main__":
    raise SystemExit(main())
