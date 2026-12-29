"""Settings shared by the stdio and HTTP proxies."""
from __future__ import annotations

import argparse
import os

from .advanced import AdvancedGateway

DEFAULT_STATE = os.path.join("~", ".mcp-gateway", "state.json")


def add_gateway_args(ap: argparse.ArgumentParser) -> None:
    ap.add_argument("--state", default=os.environ.get("MCP_GATEWAY_STATE", DEFAULT_STATE),
                    help="approval state file, shared by every proxy (default: %(default)s)")
    ap.add_argument("--safe-tools", default=os.environ.get("MCP_GATEWAY_SAFE_TOOLS", ""),
                    help="comma-separated tools you reviewed that may run without approval")
    ap.add_argument("--reapprove", action="store_true",
                    help="forget this server's approved definitions, then approve its current ones")


def gateway_from_args(args: argparse.Namespace) -> AdvancedGateway:
    safe = {t.strip() for t in args.safe_tools.split(",") if t.strip()}
    gateway = AdvancedGateway(state_path=os.path.expanduser(args.state), safe_tools=safe)
    if args.reapprove:
        gateway.forget_server(args.name)
    return gateway
