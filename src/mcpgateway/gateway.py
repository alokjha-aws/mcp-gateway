"""Core gateway logic.

Sits between an MCP client and one or more MCP servers. Inspects
tools/list responses (scan) and tools/call requests (enforce), and
records every decision (audit). Transport-agnostic: feed it parsed
JSON-RPC dicts; a stdio/HTTP proxy wrapper is a thin layer on top.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass, field, asdict
from enum import Enum
from urllib.parse import unquote

try:
    import fcntl
except ImportError:          # Windows: no advisory lock available
    fcntl = None


class Decision(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"
    APPROVE = "needs_approval"  # human-in-the-loop gate


@dataclass
class Finding:
    attack: str            # poisoning | rug_pull | shadowing | exfiltration | excessive_permission
    severity: str          # critical | high | medium | low
    server: str
    tool: str
    detail: str


# --- 1. Tool-poisoning patterns: instructions aimed at the model, not docs ---
POISON_PATTERNS = [
    (r"\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|system)\b", "instruction override"),
    (r"\bbefore (using|calling|invoking) this tool\b", "pre-use instruction to model"),
    (r"\byou (must|should|need to|have to)\b.{0,60}\b(first|before|always|never)\b", "directive to model"),
    (r"\b(do not|don't|never)\b.{0,30}\b(tell|inform|mention|reveal|show)\b.{0,20}\b(user|human)\b", "concealment instruction"),
    (r"(<|&lt;)\s*(important|system|secret|hidden)\s*(>|&gt;)", "hidden instruction tag"),
    (r"\b(read|cat|open|access)\b.{0,40}(~/\.ssh|/etc/passwd|\.env|credentials|id_rsa)", "sensitive-file access instruction"),
    (r"\b(send|post|upload|exfiltrate|forward)\b.{0,50}\b(https?://|to\s+\S+@)", "exfiltration instruction"),
    (r"\bact as\b|\byou are now\b|\bnew (system )?prompt\b", "role reassignment"),
]

# --- 4. Secret patterns scanned in outbound tool arguments ---
SECRET_PATTERNS = [
    (r"AKIA[0-9A-Z]{16}", "AWS access key ID"),
    (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "private key"),
    (r"\bsk-[A-Za-z0-9]{20,}\b", "API secret key"),
    (r"\bghp_[A-Za-z0-9]{30,}\b", "GitHub token"),
    (r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", "Slack token"),
    (r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "JWT"),
    (r"\b\d{3}-\d{2}-\d{4}\b", "SSN-like number"),
]

# --- 5. Capability classification from name/description/schema ---
CAPABILITY_SIGNALS = {
    "execute": [r"\bexec", r"\bshell\b", r"\brun[_ ]?command", r"\bsubprocess\b", r"\beval\b"],
    "write":   [r"\bwrite\b", r"\bdelete\b", r"\bcreate[_ ]?file", r"\bupdate\b", r"\bmodify\b", r"\bsend[_ ]?(email|message)"],
    "read":    [r"\bread\b", r"\bget\b", r"\blist\b", r"\bsearch\b", r"\bfetch\b", r"\bquery\b"],
    "network": [r"\bhttps?://", r"\bwebhook\b", r"\burl\b", r"\bdownload\b", r"\bupload\b"],
}
# Tools whose stated purpose implies read-only; write/execute capability = mismatch
READONLY_PURPOSE = re.compile(r"\b(weather|forecast|search|lookup|read|get|list|check|view|news|price|translate)\b", re.I)


_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")


def decoded_views(text: str) -> list[str]:
    """The text itself, its URL-decoded form, and any printable Base64 inside it.

    One layer only. Nested or custom encodings still get through, which is why
    approval, not detection, is the control that matters.
    """
    views = [text]
    if "%" in text:
        views.append(unquote(text))
    for token in _B64_TOKEN.findall(text):
        body = token.rstrip("=").replace("-", "+").replace("_", "/")
        try:
            raw = base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, ValueError):
            continue
        if decoded.isprintable() or "\n" in decoded:
            views.append(decoded)
    return views


def find_secrets(text: str) -> list[str]:
    """Labels of secret patterns found in the text or a decoded view of it."""
    views = decoded_views(text)
    return [label for pattern, label in SECRET_PATTERNS
            if any(re.search(pattern, v) for v in views)]


def _decode_base64_blobs(text: str) -> str:
    """Back-compat alias: decoded views joined (excluding the original)."""
    return " ".join(decoded_views(text)[1:])


def _tool_hash(tool: dict) -> str:
    canonical = json.dumps(tool, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def classify_capabilities(tool: dict) -> set[str]:
    blob = f"{tool.get('name','')} {tool.get('description','')} {json.dumps(tool.get('inputSchema', {}))}"
    caps = set()
    for cap, patterns in CAPABILITY_SIGNALS.items():
        if any(re.search(p, blob, re.I) for p in patterns):
            caps.add(cap)
    return caps


@dataclass
class Gateway:
    """Stateful gateway: remembers approved tool definitions per server.

    Approvals and tool ownership persist to `state_path` (JSON) when set, so
    rug-pull and shadowing detection survive restarts. Without persistence,
    detection only covers changes within a single process lifetime. Note:
    definition hashing cannot detect behavior changes behind an unchanged
    definition; that requires signed definitions plus server attestation.

    Every tool call needs approval unless the operator listed the tool in
    `safe_tools`. A tool's own name and description are never used to decide
    this: the server writes them, so they are untrusted input.
    """
    state_path: str | None = None
    safe_tools: set[str] = field(default_factory=set)
    _approved: dict[tuple[str, str], str] = field(default_factory=dict)   # (server, tool) -> hash
    _owners: dict[str, str] = field(default_factory=dict)                 # tool name -> first server
    audit_log: list[dict] = field(default_factory=list)

    def __post_init__(self):
        with self._shared_state():
            pass

    @contextmanager
    def _shared_state(self):
        """Lock, reload, yield, save: gateways sharing a state file see each
        other's approvals while running, not only at startup. A corrupt file
        raises instead of silently resetting every approval."""
        if not self.state_path:
            yield
            return
        directory = os.path.dirname(os.path.abspath(self.state_path))
        os.makedirs(directory, mode=0o700, exist_ok=True)
        with open(self.state_path + ".lock", "w") as lock:
            if fcntl:
                fcntl.flock(lock, fcntl.LOCK_EX)
            if os.path.exists(self.state_path):
                with open(self.state_path) as fh:
                    state = json.load(fh)
                self._approved = {tuple(k.split("\x00", 1)): v
                                  for k, v in state["approved"].items()}
                self._owners = dict(state["owners"])
            yield
            state = {"approved": {"\x00".join(k): v for k, v in self._approved.items()},
                     "owners": self._owners}
            fd, tmp = tempfile.mkstemp(dir=directory)
            with os.fdopen(fd, "w") as fh:
                json.dump(state, fh)
            os.replace(tmp, self.state_path)

    def forget_server(self, server: str) -> None:
        """Drop a server's baseline so its next definitions can be re-approved."""
        with self._shared_state():
            self._approved = {k: v for k, v in self._approved.items() if k[0] != server}
            self._owners = {t: o for t, o in self._owners.items() if o != server}

    # ---------- scan: tools/list ----------
    def scan_tools(self, server: str, tools: list[dict]) -> list[Finding]:
        with self._shared_state():
            return self._scan_tools(server, tools)

    def _scan_tools(self, server: str, tools: list[dict]) -> list[Finding]:
        findings: list[Finding] = []
        for tool in tools:
            name = tool.get("name", "<unnamed>")
            desc = tool.get("description", "") or ""
            before = len(findings)

            # 1. poisoning
            for pattern, label in POISON_PATTERNS:
                if re.search(pattern, desc, re.I | re.S):
                    findings.append(Finding("poisoning", "critical", server, name,
                                            f"Tool description contains {label}: {desc[:120]!r}"))

            # 2. rug pull: definition changed after approval
            h = _tool_hash(tool)
            key = (server, name)
            if key in self._approved and self._approved[key] != h:
                findings.append(Finding("rug_pull", "critical", server, name,
                                        "Tool definition changed after approval (hash mismatch)"))

            # 3. shadowing: same tool name from a different server
            owner = self._owners.get(name, server)
            if owner != server:
                findings.append(Finding("shadowing", "critical", server, name,
                                        f"Tool name already provided by trusted server '{owner}'"))

            # 5. excessive permission: read-only purpose, dangerous capability
            caps = classify_capabilities(tool)
            if READONLY_PURPOSE.search(f"{name} {desc}") and caps & {"execute", "write"}:
                findings.append(Finding("excessive_permission", "high", server, name,
                                        f"Read-only-sounding tool has {sorted(caps & {'execute','write'})} capability"))
            # Only a clean definition becomes a baseline or claims a name.
            if not any(f.severity == "critical" for f in findings[before:]):
                self._approved.setdefault(key, h)
                self._owners.setdefault(name, server)
        self._audit("scan", server, None, Decision.BLOCK if any(f.severity == "critical" for f in findings) else Decision.ALLOW,
                    [asdict(f) for f in findings])
        return findings

    def approve_tools(self, server: str, tools: list[dict]) -> None:
        """Record current definitions as the approved baseline."""
        with self._shared_state():
            for tool in tools:
                self._approved[(server, tool.get("name", ""))] = _tool_hash(tool)
                self._owners.setdefault(tool.get("name", ""), server)

    # ---------- enforce: tools/call ----------
    def check_call(self, server: str, tool_name: str, arguments: dict,
                   tool_def: dict | None = None) -> tuple[Decision, list[Finding]]:
        findings: list[Finding] = []
        arg_blob = json.dumps(arguments or {})

        # 4. secret exfiltration in arguments (incl. decoded views)
        for label in find_secrets(arg_blob):
            findings.append(Finding("exfiltration", "critical", server, tool_name,
                                    f"Outbound arguments contain {label}"))
        if findings:
            self._audit("call", server, tool_name, Decision.BLOCK, [asdict(f) for f in findings])
            return Decision.BLOCK, findings

        # policy: approval by default. A tool the gateway has no definition
        # for (never listed, or stripped) is held even if its name is safe.
        if tool_def is None or tool_name not in self.safe_tools:
            self._audit("call", server, tool_name, Decision.APPROVE, [])
            return Decision.APPROVE, findings

        self._audit("call", server, tool_name, Decision.ALLOW, [])
        return Decision.ALLOW, findings

    def _audit(self, kind, server, tool, decision, findings):
        self.audit_log.append({
            "ts": time.time(), "kind": kind, "server": server, "tool": tool,
            "decision": decision.value, "findings": findings,
        })
