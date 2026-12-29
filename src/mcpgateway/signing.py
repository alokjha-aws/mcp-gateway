"""Signed tool definitions: bind approval to content, verify provenance.

A server (or a registry) signs each tool definition with HMAC-SHA256 over its
canonical JSON. The gateway verifies before trusting the definition, so a
rug pull — or a man-in-the-middle rewriting descriptions — is detected even
on first contact, not just after a baseline was approved.

    signer = ToolSigner(key=b"...", key_id="registry-2026")
    signed = signer.sign(tool)                 # adds "_signature" field
    findings = signer.verify("server", signed) # [] if valid
"""
from __future__ import annotations

import hashlib
import hmac
import json

from .gateway import Finding

SIGNATURE_FIELD = "_signature"


def canonical(tool: dict) -> bytes:
    """Canonical JSON of the tool definition, excluding any signature."""
    body = {k: v for k, v in tool.items() if k != SIGNATURE_FIELD}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


class ToolSigner:
    def __init__(self, key: bytes, key_id: str = "default"):
        if not key:
            raise ValueError("signing key must not be empty")
        self.key = key
        self.key_id = key_id

    def _digest(self, tool: dict) -> str:
        return hmac.new(self.key, canonical(tool), hashlib.sha256).hexdigest()

    def sign(self, tool: dict) -> dict:
        """Return a copy of the tool definition carrying its signature."""
        signed = dict(tool)
        signed[SIGNATURE_FIELD] = {
            "alg": "HMAC-SHA256", "key_id": self.key_id, "sig": self._digest(tool)}
        return signed

    def verify(self, server: str, tool: dict) -> list[Finding]:
        """Findings-compatible verification: [] valid, else critical finding."""
        name = tool.get("name", "<unnamed>")
        sig = tool.get(SIGNATURE_FIELD)
        if not isinstance(sig, dict) or "sig" not in sig:
            return [Finding("unsigned_tool", "critical", server, name,
                            "Tool definition carries no signature")]
        if sig.get("key_id") != self.key_id:
            return [Finding("unsigned_tool", "critical", server, name,
                            f"Signed by unknown key '{sig.get('key_id')}' "
                            f"(expected '{self.key_id}')")]
        if not hmac.compare_digest(sig["sig"], self._digest(tool)):
            return [Finding("tampered_tool", "critical", server, name,
                            "Tool definition signature mismatch — definition was "
                            "modified after signing (possible rug pull / MITM)")]
        return []

    def verify_all(self, server: str, tools: list[dict]) -> list[Finding]:
        findings: list[Finding] = []
        for tool in tools:
            findings += self.verify(server, tool)
        return findings
