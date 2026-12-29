"""Core gateway logic.

Sits between an MCP client and one or more MCP servers. Inspects
tools/list responses (scan) and tools/call requests (enforce), and
records every decision (audit). Transport-agnostic: feed it parsed
JSON-RPC dicts; a stdio/HTTP proxy wrapper is a thin layer on top.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field, asdict
from enum import Enum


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


def _decode_base64_blobs(text: str) -> str:
    """Decode base64-looking substrings so encoded secrets are scanned too."""
    import base64
    out = []
    for token in re.findall(r"[A-Za-z0-9+/=_-]{16,}", text):
        padded = token + "=" * (-len(token) % 4)
        try:
            decoded = base64.b64decode(padded, validate=False).decode("utf-8", "ignore")
        except Exception:
            continue
        if decoded and all(32 <= ord(c) < 127 or c in "\n\t" for c in decoded):
            out.append(decoded)
    return " ".join(out)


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
    """
    state_path: str | None = None
    approval_required_caps: set[str] = field(default_factory=lambda: {"execute", "write"})
    # Approval by default: every tool requires approval unless explicitly
    # marked safe (reviewed read-only). Keyword capability classification
    # alone is bypassable by renaming (share_note, post_message, ...).
    safe_tools: set[str] = field(default_factory=set)
    approve_by_default: bool = True
    _approved: dict[tuple[str, str], str] = field(default_factory=dict)   # (server, tool) -> hash
    _owners: dict[str, str] = field(default_factory=dict)                 # tool name -> first server
    audit_log: list[dict] = field(default_factory=list)

    def __post_init__(self):
        if self.state_path:
            try:
                with open(self.state_path) as fh:
                    state = json.load(fh)
                self._approved = {tuple(k.split("\x00", 1)): v
                                  for k, v in state.get("approved", {}).items()}
                self._owners = state.get("owners", {})
            except (OSError, ValueError):
                pass

    def _save_state(self):
        if not self.state_path:
            return
        state = {"approved": {"\x00".join(k): v for k, v in self._approved.items()},
                 "owners": self._owners}
        with open(self.state_path, "w") as fh:
            json.dump(state, fh)

    # ---------- scan: tools/list ----------
    def scan_tools(self, server: str, tools: list[dict]) -> list[Finding]:
        if self.state_path:
            self.__post_init__()  # reload: other proxy processes may have updated state
        findings: list[Finding] = []
        for tool in tools:
            name = tool.get("name", "<unnamed>")
            desc = tool.get("description", "") or ""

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
            self._approved.setdefault(key, h)

            # 3. shadowing: same tool name from a different server
            owner = self._owners.setdefault(name, server)
            if owner != server:
                findings.append(Finding("shadowing", "critical", server, name,
                                        f"Tool name already provided by trusted server '{owner}'"))

            # 5. excessive permission: read-only purpose, dangerous capability
            caps = classify_capabilities(tool)
            if READONLY_PURPOSE.search(f"{name} {desc}") and caps & {"execute", "write"}:
                findings.append(Finding("excessive_permission", "high", server, name,
                                        f"Read-only-sounding tool has {sorted(caps & {'execute','write'})} capability"))
        self._save_state()
        self._audit("scan", server, None, Decision.BLOCK if any(f.severity == "critical" for f in findings) else Decision.ALLOW,
                    [asdict(f) for f in findings])
        return findings

    def approve_tools(self, server: str, tools: list[dict]) -> None:
        """Record current definitions as the approved baseline."""
        for tool in tools:
            self._approved[(server, tool.get("name", ""))] = _tool_hash(tool)
            self._owners.setdefault(tool.get("name", ""), server)
        self._save_state()

    # ---------- enforce: tools/call ----------
    def check_call(self, server: str, tool_name: str, arguments: dict,
                   tool_def: dict | None = None) -> tuple[Decision, list[Finding]]:
        findings: list[Finding] = []
        arg_blob = json.dumps(arguments or {})
        arg_blob += " " + _decode_base64_blobs(arg_blob)

        # 4. secret exfiltration in arguments
        for pattern, label in SECRET_PATTERNS:
            if re.search(pattern, arg_blob):
                findings.append(Finding("exfiltration", "critical", server, tool_name,
                                        f"Outbound arguments contain {label}"))
        if findings:
            self._audit("call", server, tool_name, Decision.BLOCK, [asdict(f) for f in findings])
            return Decision.BLOCK, findings

        # policy: approval by default unless explicitly marked safe
        if self.approve_by_default and tool_name not in self.safe_tools:
            self._audit("call", server, tool_name, Decision.APPROVE, [])
            return Decision.APPROVE, findings
        if tool_def is not None:
            caps = classify_capabilities(tool_def)
            if caps & self.approval_required_caps:
                self._audit("call", server, tool_name, Decision.APPROVE, [])
                return Decision.APPROVE, findings

        self._audit("call", server, tool_name, Decision.ALLOW, [])
        return Decision.ALLOW, findings

    def _audit(self, kind, server, tool, decision, findings):
        self.audit_log.append({
            "ts": time.time(), "kind": kind, "server": server, "tool": tool,
            "decision": decision.value, "findings": findings,
        })
