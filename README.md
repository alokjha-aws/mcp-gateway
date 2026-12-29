# MCP Security Gateway

A security proxy that sits between an MCP client (Claude Code, Cursor, a custom
agent) and MCP servers. It **scans** tool definitions, **enforces** policy on
tool calls, and **audits** every decision.

## Attacks detected

| Attack | How it works | Detection |
|---|---|---|
| Tool poisoning | Malicious instructions hidden in tool descriptions | Pattern analysis of descriptions for model-directed instructions |
| Rug pull | Tool definition changes after user approval | SHA-256 hash of approved definitions; alert on change |
| Tool shadowing | Malicious server reuses a trusted tool's name | Cross-server name ownership tracking |
| Secret exfiltration | Agent tricked into passing credentials as tool arguments | Secret-pattern scanning (AWS keys, private keys, tokens, JWTs) on outbound arguments |
| Excessive permission | Read-only-sounding tool with write/execute capability | Capability classification vs. stated purpose |

Plus policy gates: write/execute-capability calls require human approval.

## Run the demo

```bash
python3 demo/run_demo.py
```

A malicious "weather" server attempts all five attacks; the gateway blocks them.

## Run tests

```bash
python3 -m pytest tests -q
```

## Roadmap

- stdio + HTTP/SSE proxy transports (currently transport-agnostic core)
- LLM-judge scoring for subtle tool poisoning beyond patterns
- Cedar/OPA policy files instead of built-in capability rules
- Signed tool definitions / server identity verification

## Advanced checks (OWASP Agentic Top 10 + API Security Top 10)

`AdvancedGateway` adds the edge-style check families, mapped to the taxonomies:

| Check | OWASP mapping |
|---|---|
| Prompt-injection scanning of arguments **and tool results** | ASI01 Goal Hijack, ASI06 Memory/Context Poisoning |
| Schema validation (required/type/maxLength, unexpected args) | ASI02 Tool Misuse, API3 Broken Object Property Authorization |
| Caller identity + per-tool ACL | ASI03 Identity & Privilege Abuse, API5 Broken Function-Level Authorization |
| SQLi / shell / path-traversal / SSRF / XSS payload detection | ASI05 Unexpected Code Execution |
| Rate limits + hourly cost/token budgets | ASI08 Cascading Failures, API4 Unrestricted Resource Consumption |
| Protocol compliance + payload-size caps | API8 Security Misconfiguration |
| Secret scanning on egress arguments | Sensitive-data exfiltration |
| Harmful-content request detection | Harmful content |
