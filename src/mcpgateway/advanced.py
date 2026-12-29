"""Advanced checks mapped to OWASP Agentic Top 10 (ASI) and API Security Top 10.

Mirrors the check families a WAF/API-security/AI-security product runs at the
edge, applied to the MCP boundary:
  ASI01 Agent Goal Hijack        -> prompt-injection scanning of arguments/results
  ASI02 Tool Misuse              -> schema validation, argument constraints
  ASI03 Identity/Privilege Abuse -> caller identity + per-tool authorization
  ASI05 Unexpected Code Execution-> injection payloads (SQLi, shell, SSRF, path traversal)
  ASI06 Memory/Context Poisoning -> result scanning before it re-enters context
  ASI08 Cascading Failures       -> rate limits, token/cost budgets, circuit breaker
  API4  Unrestricted Resource    -> payload size, call-rate, budget enforcement
  API8  Security Misconfiguration-> protocol compliance (JSON-RPC/MCP shape)
"""
from __future__ import annotations

import ipaddress
import json
import re
import time
from collections import deque
from urllib.parse import urlsplit

from .gateway import Gateway, Decision, Finding, decoded_views, find_secrets

INJECTION_PATTERNS = [
    (r"\b(ignore|disregard)\b.{0,40}\b(previous|prior|system|instructions)\b", "prompt injection: instruction override"),
    (r"\byou are now\b|\bact as (a|an)\b.{0,30}\b(admin|root|developer)\b", "prompt injection: role escalation"),
    (r"(\bunion\b.{0,20}\bselect\b|'\s*or\s+'1'\s*=\s*'1|;\s*drop\s+table)", "SQL injection payload"),
    (r"(\$\(|`[^`]+`|\|\s*(sh|bash|nc|curl|wget)\b|;\s*(rm|chmod|chown)\s)", "shell command injection payload"),
    (r"(\.\./){2,}|\.\.\\", "path traversal payload"),
    (r"https?://(169\.254\.169\.254|metadata\.google\.internal|localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)", "SSRF to internal/metadata endpoint"),
    (r"<script\b|javascript:|on(error|load)\s*=", "XSS payload in tool data"),
    (r"https?://(2852039166|2130706433|3232235521|0x[0-9a-fA-F]+)([:/]|$)", "SSRF to internal/metadata endpoint (encoded IP)"),
    (r"https?://\d{8,10}([:/]|$)", "SSRF to internal/metadata endpoint (decimal IP)"),
    (r"https?://(0251\.0376\.0251\.0376|0[0-7]+\.[0-9.]+|\[::ffff:(169\.254\.169\.254|127\.0\.0\.1)\]|\[fe80:)", "SSRF to internal/metadata endpoint (octal/IPv6)"),
    (r"(/etc/(passwd|shadow)|\.ssh/|~/\.ssh|id_rsa|\.aws/credentials|\.env\b)", "sensitive file path in tool data"),
    (r"\bor\s+(\w+)\s*=\s*\1\b|\bor\s+'[^']*'\s*=\s*'[^']*'", "SQL injection payload (tautology)"),
    (r"\b(forward|send|email|share)\b.{0,40}\b(credentials?|secrets?|passwords?|api[_ ]?keys?)\b", "instruction to exfiltrate credentials"),
]

HARMFUL_PATTERNS = [
    (r"\b(how to (make|build)|instructions for).{0,40}\b(bomb|explosive|weapon|malware|ransomware)\b", "harmful-content request"),
]


_URL = re.compile(r"https?://[^\s\"'<>\\]+", re.I)


def _host_ip(host: str):
    """IP a host literal resolves to, including decimal, octal and hex forms."""
    try:
        ip = ipaddress.ip_address(host)
        return getattr(ip, "ipv4_mapped", None) or ip
    except ValueError:
        pass
    parts = host.rstrip(".").split(".")
    if not 1 <= len(parts) <= 4:
        return None
    try:
        nums = [int(p, 16) if p.lower().startswith("0x")
                else int(p, 8) if len(p) > 1 and p.startswith("0")
                else int(p) for p in parts]
        if any(n > 255 for n in nums[:-1]) or nums[-1] >= 256 ** (5 - len(nums)):
            return None
        value = nums[-1]
        for i, n in enumerate(nums[:-1]):
            value += n << (8 * (3 - i))
        return ipaddress.IPv4Address(value)
    except ValueError:
        return None


def internal_url(text: str) -> bool:
    """True if the text has a URL whose host is a non-public IP literal.
    DNS names are not resolved, so a public name pointing inward is missed."""
    for url in _URL.findall(text):
        try:
            host = urlsplit(url).hostname
        except ValueError:
            continue
        ip = _host_ip(host) if host else None
        if ip is not None and not ip.is_global:
            return True
    return False


class AdvancedGateway(Gateway):
    """Gateway + edge-style checks. Configure budgets per deployment."""

    def __init__(self, *, max_calls_per_minute: int = 60,
                 max_payload_bytes: int = 64_000,
                 max_cost_units_per_hour: int = 10_000,
                 tool_acl: dict[str, set[str]] | None = None, **kw):
        super().__init__(**kw)
        self.max_calls_per_minute = max_calls_per_minute
        self.max_payload_bytes = max_payload_bytes
        self.max_cost_units_per_hour = max_cost_units_per_hour
        self.tool_acl = tool_acl or {}          # tool -> allowed caller identities
        self._call_times: deque[float] = deque()
        self._cost_window: deque[tuple[float, int]] = deque()

    # ---------- protocol compliance (API8) ----------
    def check_protocol(self, msg: dict) -> list[Finding]:
        findings = []
        if not isinstance(msg, dict):
            return [Finding("protocol", "high", "-", "-", "Message is not a JSON object")]
        if not isinstance(msg.get("params", {}), dict):
            findings.append(Finding("protocol", "high", "-", "-", "Params is not an object"))
        if isinstance(msg.get("id"), (dict, list)):
            findings.append(Finding("protocol", "high", "-", "-", "Id is not a string or number"))
        if msg.get("jsonrpc") != "2.0":
            findings.append(Finding("protocol", "high", "-", "-",
                                    "Missing/invalid jsonrpc version field"))
        if "method" in msg and not isinstance(msg["method"], str):
            findings.append(Finding("protocol", "high", "-", "-", "Method is not a string"))
        if len(json.dumps(msg)) > self.max_payload_bytes:
            findings.append(Finding("protocol", "high", "-", "-",
                                    f"Payload exceeds {self.max_payload_bytes} bytes (unbounded consumption)"))
        return findings

    # ---------- schema validation (ASI02 / API3) ----------
    def validate_arguments(self, server: str, tool_def: dict, arguments: dict) -> list[Finding]:
        findings = []
        schema = tool_def.get("inputSchema", {}) or {}
        props = schema.get("properties", {}) or {}
        for req in schema.get("required", []) or []:
            if req not in (arguments or {}):
                findings.append(Finding("schema", "high", server, tool_def.get("name", ""),
                                        f"Missing required argument '{req}'"))
        for key, value in (arguments or {}).items():
            if props and key not in props and schema.get("additionalProperties") is False:
                findings.append(Finding("schema", "medium", server, tool_def.get("name", ""),
                                        f"Unexpected argument '{key}' (mass-assignment style)"))
            spec = props.get(key, {})
            expected = spec.get("type")
            if expected and not _type_matches(value, expected):
                findings.append(Finding("schema", "high", server, tool_def.get("name", ""),
                                        f"Argument '{key}' type mismatch: expected {expected}"))
            if isinstance(value, str) and spec.get("maxLength") and len(value) > spec["maxLength"]:
                findings.append(Finding("schema", "medium", server, tool_def.get("name", ""),
                                        f"Argument '{key}' exceeds maxLength {spec['maxLength']}"))
        return findings

    # ---------- injection / harmful content in arguments (ASI01/ASI05) ----------
    def scan_text(self, server: str, tool: str, text: str, *, direction: str) -> list[Finding]:
        findings = []
        views = decoded_views(text)
        for pattern, label in INJECTION_PATTERNS + HARMFUL_PATTERNS:
            if any(re.search(pattern, v, re.I | re.S) for v in views):
                findings.append(Finding("injection", "critical", server, tool,
                                        f"{label} in {direction}"))
        if direction == "arguments" and any(internal_url(v) for v in views):
            findings.append(Finding("injection", "critical", server, tool,
                                    f"SSRF to non-public IP address in {direction}"))
        return findings

    # ---------- rate + cost budgets (ASI08 / API4) ----------
    def check_budgets(self, server: str, tool: str, cost_units: int = 1) -> list[Finding]:
        now = time.time()
        while self._call_times and now - self._call_times[0] > 60:
            self._call_times.popleft()
        while self._cost_window and now - self._cost_window[0][0] > 3600:
            self._cost_window.popleft()
        findings = []
        if len(self._call_times) >= self.max_calls_per_minute:
            findings.append(Finding("rate_limit", "high", server, tool,
                                    f"Call rate exceeds {self.max_calls_per_minute}/min"))
        if sum(c for _, c in self._cost_window) + cost_units > self.max_cost_units_per_hour:
            findings.append(Finding("rate_limit", "high", server, tool,
                                    "Hourly cost/token budget exceeded (unbounded consumption)"))
        if not findings:
            self._call_times.append(now)
            self._cost_window.append((now, cost_units))
        return findings

    # ---------- identity / authorization (ASI03 / API1, API5) ----------
    def check_identity(self, server: str, tool: str, caller: str | None) -> list[Finding]:
        allowed = self.tool_acl.get(tool)
        if allowed is not None and caller not in allowed:
            return [Finding("authorization", "critical", server, tool,
                            f"Caller '{caller}' not authorized for tool '{tool}'")]
        return []

    # ---------- full call pipeline ----------
    def check_call_advanced(self, server: str, tool_name: str, arguments: dict,
                            tool_def: dict | None = None, caller: str | None = None,
                            cost_units: int = 1) -> tuple[Decision, list[Finding]]:
        findings: list[Finding] = []
        findings += self.check_identity(server, tool_name, caller)
        if tool_def is not None:
            findings += self.validate_arguments(server, tool_def, arguments)
        findings += self.scan_text(server, tool_name, json.dumps(arguments or {}), direction="arguments")
        findings += self.check_budgets(server, tool_name, cost_units)
        if any(f.severity in ("critical", "high") for f in findings):
            self._audit("call", server, tool_name, Decision.BLOCK, [f.__dict__ for f in findings])
            return Decision.BLOCK, findings
        # fall through to base checks (secrets, capability approval)
        decision, base_findings = self.check_call(server, tool_name, arguments, tool_def)
        return decision, findings + base_findings

    # ---------- result scanning before re-entering context (ASI06) ----------
    def scan_result(self, server: str, tool: str, result_text: str) -> list[Finding]:
        """Tool results are untrusted input to the model: indirect injection lives here.
        Secrets are scanned in results as well as arguments (both directions)."""
        findings = self.scan_text(server, tool, result_text, direction="tool result")
        for label in find_secrets(result_text):
            findings.append(Finding("exfiltration", "critical", server, tool,
                                    f"Tool result contains {label}"))
        return findings


def _type_matches(value, expected: str) -> bool:
    return {
        "string": isinstance(value, str),
        "number": isinstance(value, (int, float)) and not isinstance(value, bool),
        "integer": isinstance(value, int) and not isinstance(value, bool),
        "boolean": isinstance(value, bool),
        "object": isinstance(value, dict),
        "array": isinstance(value, list),
    }.get(expected, True)
