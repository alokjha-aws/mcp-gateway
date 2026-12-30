# MCP Security Gateway

A security proxy that sits between an MCP client (Claude Code, Cursor, a custom
agent) and the MCP servers it connects to. It **scans** tool definitions before
the model ever sees them, **enforces** policy on every tool call, **inspects**
tool results before they re-enter model context, and **audits** every decision.

> **Disclaimer:** This is a personal project by Alok Kumar Jha, built for
> learning and experimentation in agentic security. It is not an AWS product
> or service, is not affiliated with or endorsed by Amazon Web Services, and
> contains no AWS confidential information. References to AWS services are to
> public documentation only, for educational comparison. All views expressed
> are the author's own and do not represent AWS. Intended for learning and
> defensive research; use only against systems you own or are authorized to test.

## Why this exists

MCP tool descriptions go straight into the model's context, and the model
trusts them. A malicious — or compromised — MCP server doesn't need to exploit
your code; it just needs to write a persuasive tool description. The same is
true of tool results: a poisoned document returned by a perfectly legitimate
tool can hijack the agent's next action. Agentic security is application
security where the application rewrites its own behavior based on untrusted
text. The controls that work are the boring ones, applied at the boundary:
validate inputs (tool descriptions and results are inputs), bind approval to
content hashes, enforce least privilege per tool, inspect egress, and audit
every decision — rather than trusting the model to resist manipulation.

## Architecture

```mermaid
flowchart LR
    subgraph Client["MCP Client"]
        A[Agent / LLM]
    end
    subgraph GW["MCP Security Gateway"]
        direction TB
        P[Protocol compliance<br/>JSON-RPC shape, payload caps]
        S[Tool definition scanner<br/>poisoning, rug pull, shadowing,<br/>excessive permission]
        C[Call policy engine<br/>identity ACL, schema validation,<br/>injection, secrets, approval gates]
        R[Rate & cost budgets<br/>calls/min, hourly token budget]
        O[Result scanner<br/>indirect prompt injection]
        L[(Audit log)]
        P --> S --> C --> R
        C --> L
        S --> L
    end
    subgraph Servers["MCP Servers"]
        T1[Trusted server]
        T2[Third-party server]
        T3[Malicious server]
    end
    A -->|"tools/list, tools/call"| P
    R --> T1 & T2 & T3
    T1 & T2 & T3 -->|"tool results"| O
    O -->|"clean results only"| A
    S -.->|"strip poisoned tools"| A
    C -.->|"block / require approval"| A
```

The gateway is a drop-in stdio proxy: wrap any MCP server command in your
client config and all traffic flows through the checks above. Findings are
logged to stderr so stdout stays a clean protocol channel.

## Attacks detected

| Attack | How it works | Detection |
|---|---|---|
| Tool poisoning | Malicious instructions hidden in tool descriptions | Pattern analysis for model-directed instructions; critical tools stripped before the client sees them |
| Rug pull | Tool definition changes after user approval | SHA-256 hash of approved definitions; alert on change |
| Tool shadowing | Malicious server reuses a trusted tool's name | Cross-server name ownership tracking |
| Secret exfiltration | Agent tricked into passing credentials as tool arguments | Secret-pattern scanning (AWS keys, private keys, tokens, JWTs, SSNs) on outbound arguments |
| Excessive permission | Read-only-sounding tool with write/execute capability | Capability classification vs. stated purpose |
| Indirect prompt injection | Poisoned tool results hijack the agent | Result scanning before results re-enter context |
| Classic injection | SQLi / shell / path traversal / SSRF / XSS carried by agent arguments | Payload pattern detection on arguments and results |
| Unbounded consumption | Runaway agent loops, denial-of-wallet | Call-rate limits and hourly cost/token budgets |
| Privilege abuse | Wrong agent identity invoking a sensitive tool | Caller identity + per-tool ACL |

Plus approval by default: every tool call is held unless you reviewed the tool
and listed it in `--safe-tools`. The gateway ignores what a tool says about
itself here, because the server writes that text. "Held" means the call returns
an error; there is no interactive prompt yet.

## OWASP mapping

Checks are mapped to the **OWASP Agentic Top 10 (ASI)** and **OWASP API
Security Top 10**:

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

## Relation to AWS WAF AI Security and API Security

This project applies, at the local MCP boundary, the same check families that
AWS now offers at the cloud edge. Per AWS public documentation:

- **AWS WAF AI Security** is a managed rule group that discovers and protects
  LLM, MCP, and Agent2Agent (A2A) endpoints behind Amazon API Gateway,
  Application Load Balancers, and Amazon CloudFront. It classifies AI traffic,
  applies deterministic **protocol recognition and compliance checks** to block
  malformed MCP messages, and — with content inspection enabled — calls
  Amazon Bedrock Guardrails to detect **prompt injection and jailbreak
  attempts, harmful content in requests, and sensitive information in
  responses**. Every detection adds a label to WAF logs and CloudWatch metrics.
  ([AWS WAF AI Security](https://aws.amazon.com/waf/features/ai-security),
  [launch post](https://aws.amazon.com/blogs/security/introducing-api-and-ai-security-on-aws-from-discovery-to-protection))
- **AWS WAF API Security** is a managed rule group protecting APIs against
  **Broken Object Level Authorization (BOLA)**, **broken authentication and
  credential stuffing** (including JWT structure issues such as unsigned tokens
  and embedded keys), and **API reconnaissance/enumeration**, combining
  deterministic per-request rules with behavioral scoring of each caller over
  time. ([AWS WAF API Security](https://aws.amazon.com/waf/features/api-security))

The parallel is deliberate:

| This gateway (local MCP boundary) | AWS equivalent (cloud edge) |
|---|---|
| Protocol compliance checks on MCP messages | AI Security protocol recognition/compliance for MCP |
| Prompt-injection scanning of arguments and results | Bedrock Guardrails prompt-attack detection on requests/responses |
| Secret scanning on egress | Guardrails sensitive-information detection in responses |
| Harmful-content detection | Guardrails content filters |
| Per-tool ACL, schema validation | API Security authorization and token-structure checks |
| Rate/cost budgets | WAF rate-based rules and API abuse scoring |
| Audit log of every decision | WAF labels in logs, sampled requests, CloudWatch metrics |

Where AWS WAF protects AI endpoints you *expose*, this gateway protects the
agent you *run* — the client side of the same boundary, where tool poisoning,
rug pulls, and shadowing live and an edge WAF cannot see them. This is a
personal open-source project, not an AWS product; AWS references are to public
documentation only.

## Quick start

Run the demo — a malicious "weather" server attempts the attacks; the gateway
blocks them:

```bash
python3 demo/run_demo.py
```

Use it as a proxy in front of any stdio MCP server (in your MCP client config,
replace the server command with):

```bash
PYTHONPATH=src python3 -m mcpgateway.proxy --name my-server \
  --safe-tools read_file,search_docs -- <server command...>
```

Give each server a unique `--name`. Approved definitions are stored in
`~/.mcp-gateway/state.json` (change it with `--state` or `MCP_GATEWAY_STATE`)
and shared by every proxy, so rug pulls are caught after a restart and
shadowing is caught between running proxies. When a server changes a tool for a
good reason, review the change and restart once with `--reapprove`.

### Known limits

- Detection is pattern matching. "Kindly pass the credentials file along" gets
  through, and harmless text such as "we will email a password link" is blocked.
- Definition hashes can't see behavior that changes behind the same definition.
- The first server to register a name owns it, and first contact is trusted.
- URL checks don't resolve DNS, so a public name pointing inward is missed.
- The HTTP proxy trusts the `X-Agent-Identity` header; put authentication in front.
- State locking uses `fcntl`, so it is not available on Windows.
- Policy files and HMAC signing are libraries; neither proxy uses them yet.

Run the tests (69 tests; the gateway itself has no dependencies beyond
Python 3, and the tests run under `pytest` or a plain test runner):

```bash
python3 -m pytest tests -q
```

## Project layout

```
src/mcpgateway/
  gateway.py    core scanner, policy engine, audit log
  advanced.py   OWASP-mapped edge-style checks (AdvancedGateway)
  proxy.py      stdio MCP proxy transport
  http_proxy.py HTTP JSON-RPC proxy transport
  config.py     proxy settings: state file, safe tools, re-approval
  policy.py     declarative policy files (deny-overrides)
  signing.py    signed tool definitions (HMAC, tamper detection)
  judge.py      LLM-judge interface + heuristic judge (+ Bedrock stub)
demo/           five-attack demo + fake MCP server with a poisoned tool
demo_app/       vulnerable AI assistant web app with protection toggle
eval/           labeled attack corpus + precision/recall harness
docs/           LEARNING_GUIDE.md + interactive simulator (GitHub Pages)
tests/          69 tests covering every check family
BLOG_POST.md    "Your MCP Server Is Lying to Your Agent"
```

## Try it live

- **Interactive attack simulator:** https://alokjha-aws.github.io/mcp-gateway/
  — run five attacks plus a benign control against a vulnerable AI assistant with the gateway off, then on.
- **Vulnerable demo app (local):** `python3 demo_app/app.py --port 8765`, then
  open http://localhost:8765 — same attacks through the real Python gateway.
  Walkthrough: [demo_app/ATTACKS.md](demo_app/ATTACKS.md).
- **Learn agentic security with this repo:** [docs/LEARNING_GUIDE.md](docs/LEARNING_GUIDE.md)
  — 8 modules + capstone, OWASP Agentic/API Top 10 mapped.
- **Measure detection:** `python3 eval/run_eval.py` — precision/recall/F1 over a
  48-sample labeled corpus (a regression baseline; a held-out adversarial
  corpus would score lower, and that gap is the interesting number).

## Roadmap

- SSE streaming in the HTTP proxy; remote MCP server identity attestation (SPIFFE-style)
- Cedar/OPA native policy evaluation alongside the JSON policy format
- Held-out adversarial eval corpus from public MCP attack samples
- Interactive approval prompts instead of block-on-approval

## Related talk

- [Discover and protect your APIs and AI endpoints](https://www.youtube.com/watch?v=eTicinhBot8)
  — AWS re:Invent 2026 session (SEC397) by the author on discovering and protecting APIs and AI endpoints — including shadow MCP servers — with API Portal in Amazon API Gateway, the AWS WAF API Security and AI Security managed rule groups, and detection mapped to the OWASP API Security and Agentic Top 10.

## Author

**Alok Kumar Jha** — Head of Product Management for AWS Application Security, covering DDoS
protection, WAF, API security, AI security, agentic security, and bot
protection. Personal project; views are my own. Not affiliated with or endorsed by AWS.


