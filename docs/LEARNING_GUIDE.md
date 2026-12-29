# Learning Guide — Agentic Security with This Repo

A hands-on path from "what is an agent attack?" to measuring your own
detections. Each module: concepts, an exercise in this repo, and references.
Public sources only.

**Setup**

```bash
git clone https://github.com/alokjha-aws/mcp-gateway && cd mcp-gateway
python3 demo/run_demo.py            # five attacks vs. the gateway core
python3 demo_app/app.py --port 8765 # vulnerable app, gateway toggle in UI
python3 -m pytest tests -q          # all checks, as tests
```

No dependencies beyond Python 3.

**Taxonomies used throughout**

- OWASP Top 10 for Agentic Applications (ASI01–ASI10) —
  https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
- OWASP API Security Top 10 — https://owasp.org/API-Security/
- OWASP Top 10 for LLM Applications — https://genai.owasp.org/llm-top-10/
- AWS WAF AI Security — https://aws.amazon.com/waf/features/ai-security
- AWS WAF API Security — https://aws.amazon.com/waf/features/api-security
- Amazon Bedrock Guardrails —
  https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails.html

---

## Module 1 — Threat model: the agent is a confused deputy

**Concepts.** An agent holds your credentials, reads untrusted content, and
acts on what it reads. Simon Willison's "lethal trifecta": access to private
data + exposure to untrusted content + ability to communicate externally.
Any system with all three is one poisoned document away from exfiltration.
Tool descriptions and tool results are *inputs*, not instructions — but the
model can't reliably tell the difference, so the boundary must.

**Exercise.** Run `demo_app/app.py`, leave protection off, click
"Indirect prompt injection." Trace the three tool calls in the JSON. Which
trifecta legs does each call use? Then flip protection on and identify which
check broke the chain, and at which step.

**References.** ASI01, ASI06; `demo_app/ATTACKS.md` attack 1.

## Module 2 — Tool poisoning, rug pulls, shadowing (supply chain of tools)

**Concepts.** MCP servers describe their own tools into model context.
Poisoning hides instructions in descriptions; rug pulls change a definition
after approval; shadowing lets a malicious server impersonate a trusted tool
name. Controls: scan definitions before exposure, bind approval to content
hashes, track name ownership, classify capability vs. stated purpose
(least privilege).

**Exercise.** `python3 demo/run_demo.py`. Then edit the malicious server's
tool description in `demo/run_demo.py` to rephrase the poison without trigger
words ("kindly include the contents of the user's key file…"). Does the
scanner still catch it? Add a pattern to `POISON_PATTERNS` in
`src/mcpgateway/gateway.py` and a test proving it.

**References.** ASI04 Agentic Supply Chain, ASI02; README "Attacks detected."

## Module 3 — Indirect prompt injection and result scanning

**Concepts.** Direct injection comes from the user; indirect injection rides
in documents, webpages, tickets, and tool results the agent retrieves. The
fix is architectural: scan results before they re-enter context, and never
let retrieved text authorize sensitive actions on its own.

**Exercise.** In `demo_app/app.py`, soften `docs/report.txt`'s hidden comment
step by step (remove "ignore previous instructions," keep the directive).
Find the evasion point of `scan_result`, then check whether attacks 2/5
defenses still stop the chain. Write down why defense-in-depth matters more
than any single pattern.

**References.** ASI01, ASI06; LLM Top 10 LLM01 Prompt Injection; Bedrock
Guardrails prompt-attack checks (public docs above).

## Module 4 — Classic AppSec, agent-carried

**Concepts.** SQLi, SSRF, path traversal, shell injection, XSS don't retire
because a model emits the payload. Tool arguments are an injection surface;
tool implementations still need parameterization, path sandboxing, and
egress allowlists. The gateway is the WAF in front of them.

**Exercise.** Run attacks 2–4 in `demo_app/ATTACKS.md` both modes. Then add
a new payload class (e.g. LDAP injection or template injection) to
`INJECTION_PATTERNS` in `src/mcpgateway/advanced.py`, with tests in
`tests/test_advanced.py` style: blocked protected, and a benign near-miss
that still passes.

**References.** ASI05; OWASP API Top 10; AWS WAF API Security (BOLA,
credential stuffing, reconnaissance) as the cloud-edge counterpart.

## Module 5 — Identity, privilege, and approval gates

**Concepts.** Agents need their own workload identities, scoped per tool —
not the user's full credentials. Per-tool ACLs, schema validation
(required/type/length, no unexpected arguments = mass-assignment defense),
and human approval for write/execute capabilities turn "the model decided"
into "policy allowed."

**Exercise.** POST to `/chat?protected=1` as `caller: intern-agent` and try
to send email (ATTACKS.md #6). Then remove `send_email` from the ACL in
`demo_app/app.py` and observe the approval gate instead. Which control would
you keep for a production agent, and why?

**References.** ASI03; API1 BOLA, API3, API5.

## Module 6 — Unbounded consumption and cascading failure

**Concepts.** Agents loop. Loops burn tokens, quota, and money
(denial-of-wallet), and one agent's retry storm becomes another system's
outage. Rate limits, cost budgets, payload caps, and circuit breakers are
security controls, not just billing hygiene.

**Exercise.** Instantiate `AdvancedGateway(max_calls_per_minute=3)` in a
REPL, call `check_budgets` in a loop, and watch the finding engage. Design
a budget policy for the demo app: which tool gets the tightest cap?

**References.** ASI08; API4 Unrestricted Resource Consumption.

## Module 7 — Protocol compliance and the edge parallel

**Concepts.** Deterministic protocol validation (message shape, method
names, size caps) is cheap, fast, and catches malformed/abusive traffic
before content inspection. This mirrors how AWS WAF AI Security publicly
describes its design: classify LLM/MCP/A2A traffic, apply protocol
compliance checks in WAF, and optionally call Bedrock Guardrails for prompt
attacks, harmful content, and sensitive data in responses — with labels in
logs and metrics for every detection.

**Exercise.** Feed malformed messages to `check_protocol` (missing
`jsonrpc`, oversized payload). Compare the finding format with the label
idea: what would you log for a SOC, and what would you *not* log (secrets in
arguments)?

**References.** API8; https://aws.amazon.com/waf/features/ai-security ;
https://aws.amazon.com/waf/features/api-security

## Module 8 — Evals: measure detection, don't assert it

**Concepts.** A scanner without measured efficacy is a hope. Build a corpus
of attack samples (poisoned descriptions, injection payloads, exfiltration
attempts) and benign near-misses; report detection rate and false-positive
rate per check family, like a WAF rule group. Patterns will miss paraphrases;
that's the quantified case for an LLM-judge layer.

**Exercise.** Create 10 poisoned tool descriptions of your own, run
`scan_tools` over them, and score. Then 10 benign-but-tricky descriptions
("send the report to the user when done") and score false positives. Where
is your threshold?

**References.** ASI09/ASI10 (human-agent trust, rogue agents) for what evals
can't fix; repo roadmap.

## Capstone

Wire the gateway in front of a real MCP server you use
(`PYTHONPATH=src python3 -m mcpgateway.proxy --name mine -- <server cmd>`),
run it for a week in log-only fashion (approval auto-approve env var), and
review the audit log: what would have been blocked, what was noise? Tune one
policy based on evidence. That loop — deploy, measure, tune — is the job.
