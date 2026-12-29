"""Declarative policy files for tool-call authorization (Cedar/OPA-inspired).

Policy file format (JSON)::

    {
      "version": 1,
      "default": "deny",            // "allow" | "deny" when no rule matches
      "rules": [
        {
          "id": "deny-shell-for-interns",
          "effect": "deny",          // "allow" | "deny" | "approve"
          "principal": "intern-*",   // caller glob, "*" = anyone
          "tool": "run_*",           // tool-name glob
          "action": "tools/call",    // optional, default "tools/call"
          "conditions": {            // all must hold for the rule to match
            "capability": "execute", // tool must have this capability
            "argument_contains": "rm ",   // substring in JSON-encoded arguments
            "argument_matches": "https?://", // regex on JSON-encoded arguments
            "caller_in": ["a", "b"], // caller must be in this list
            "caller_not_in": ["root"]
          }
        }
      ]
    }

Evaluation is **deny-overrides** (like Cedar): any matching deny rule wins;
otherwise any matching approve rule requires human approval; otherwise any
matching allow permits; otherwise the policy default applies. Every decision
names the rule that decided it, so audit logs explain themselves.

Usage::

    engine = PolicyEngine.from_file("policy.json")
    decision, rule_id = engine.evaluate(caller="intern-agent", tool="run_shell",
                                        arguments={"cmd": "ls"}, tool_def=tool)
"""
from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field

from .gateway import Decision, classify_capabilities

_EFFECTS = {"allow": Decision.ALLOW, "deny": Decision.BLOCK, "approve": Decision.APPROVE}


@dataclass
class Rule:
    id: str
    effect: str
    principal: str = "*"
    tool: str = "*"
    action: str = "tools/call"
    conditions: dict = field(default_factory=dict)

    def matches(self, *, caller: str | None, tool: str, action: str,
                arguments: dict, tool_def: dict | None) -> bool:
        if not fnmatch.fnmatch(caller or "", self.principal):
            return False
        if not fnmatch.fnmatch(tool, self.tool):
            return False
        if action != self.action:
            return False
        arg_blob = json.dumps(arguments or {})
        for key, expected in self.conditions.items():
            if key == "capability":
                caps = classify_capabilities(tool_def) if tool_def else set()
                if expected not in caps:
                    return False
            elif key == "argument_contains":
                if expected not in arg_blob:
                    return False
            elif key == "argument_matches":
                if not re.search(expected, arg_blob, re.I | re.S):
                    return False
            elif key == "caller_in":
                if caller not in expected:
                    return False
            elif key == "caller_not_in":
                if caller in expected:
                    return False
            else:
                raise ValueError(f"Unknown condition {key!r} in rule {self.id!r}")
        return True


class PolicyEngine:
    """Standalone declarative policy evaluator (deny-overrides)."""

    def __init__(self, rules: list[Rule], default: str = "deny"):
        if default not in _EFFECTS:
            raise ValueError(f"default must be one of {sorted(_EFFECTS)}")
        for r in rules:
            if r.effect not in _EFFECTS:
                raise ValueError(f"Rule {r.id!r}: effect must be one of {sorted(_EFFECTS)}")
        self.rules = rules
        self.default = default

    @classmethod
    def from_dict(cls, data: dict) -> "PolicyEngine":
        rules = [Rule(id=r["id"], effect=r["effect"],
                      principal=r.get("principal", "*"), tool=r.get("tool", "*"),
                      action=r.get("action", "tools/call"),
                      conditions=r.get("conditions", {}))
                 for r in data.get("rules", [])]
        return cls(rules, default=data.get("default", "deny"))

    @classmethod
    def from_file(cls, path: str) -> "PolicyEngine":
        with open(path) as f:
            return cls.from_dict(json.load(f))

    def evaluate(self, *, caller: str | None, tool: str, arguments: dict | None = None,
                 tool_def: dict | None = None, action: str = "tools/call") -> tuple[Decision, str | None]:
        """Return (decision, deciding rule id or None for default)."""
        matched = [r for r in self.rules
                   if r.matches(caller=caller, tool=tool, action=action,
                                arguments=arguments or {}, tool_def=tool_def)]
        for effect in ("deny", "approve", "allow"):   # deny-overrides
            for r in matched:
                if r.effect == effect:
                    return _EFFECTS[effect], r.id
        return _EFFECTS[self.default], None
