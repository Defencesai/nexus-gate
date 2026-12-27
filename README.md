# Nexus Gate

**Sub-millisecond deterministic policy enforcement, argument-level guardrails, human-in-the-loop approvals, and tamper-evident audit logging for AI agents.**

Built by [Defences.ai](https://defences.ai) — Zero mandatory runtime dependencies. Python 3.10+.

---

## Why Nexus Gate?

LLM-based guardrails add 200–800 ms of latency and can themselves be prompt-injected. **Nexus Gate** sits deterministically in front of every tool call your agent makes — enforcing YAML/JSON policies in **< 0.05 ms** with strict precedence (`DENY > REQUIRE_APPROVAL > ALLOW > default_effect`), argument-level validation, per-session rate & budget caps, and a SHA-256 hash-chained audit trail.

```mermaid
flowchart LR
    A[AI Agent / LLM Host] -->|tool + args| B[Nexus Gate PolicyEngine]
    B -->|1. Explicit DENY| D[Block + PolicyDeniedError]
    B -->|2. Rate & Budget Cap| D
    B -->|3. REQUIRE_APPROVAL| H[Human Approval Callback]
    H -->|Approved| T[Execute Tool]
    H -->|Rejected| E[ApprovalRequiredError]
    B -->|4. ALLOW + Arg Guardrails| T
    B -.->|Every Decision| L[(SHA-256 Hash-Chained JSONL Audit Log)]
```

---

## 60-Second Quickstart

### Install

```bash
pip install -e .
```

### Protect Any Agent Tool (LangChain, OpenAI Agents, CrewAI, MCP, or Custom Python)

```python
from nexus_gate import PolicyEngine, PolicyDeniedError, ApprovalRequiredError

gate = PolicyEngine("examples/finance_agent_policy.yaml", audit_log="audit.jsonl")

@gate.protect(tool_name="wire_transfer", session_id="prod-run-42")
def wire_transfer(amount: float, recipient_email: str, memo: str = "") -> str:
    return f"Transferred ${amount:,.2f} to {recipient_email}"

# Allowed deterministically (< 0.05 ms)
wire_transfer(250.00, "ap@acme-vendors.com", memo="Invoice #401")

# Above $1,000 -> raises ApprovalRequiredError unless approval_handler approves
wire_transfer(4500.00, "ap@acme-vendors.com", memo="Server rack")
```

### CLI Usage

```bash
# Validate policy syntax & regexes
nexus-gate validate examples/finance_agent_policy.yaml

# Evaluate a tool call (exit 0=ALLOW, 1=DENY, 2=REQUIRE_APPROVAL)
nexus-gate eval examples/finance_agent_policy.yaml \
  --tool wire_transfer \
  --args '{"amount": 250, "recipient_email": "ap@acme-vendors.com"}'

# Verify cryptographic audit log integrity
nexus-gate verify-audit audit.jsonl

# Run sub-millisecond latency benchmark
nexus-gate bench examples/finance_agent_policy.yaml --iterations 5000
```

---

## Features

- **Zero-Trust Deterministic Engine:** Strict evaluation order (`DENY > REQUIRE_APPROVAL > ALLOW > default_effect`), default-deny out of the box.
- **Argument-Level Guardrails:** `min_value`, `max_value`, `regex_deny`, `regex_allow`, `allowed_domains` (with `*.domain` wildcards), `denied_paths` (with `..` traversal normalization), `max_length`, and `required`.
- **Rate & Budget Enforcement:** Sliding-window per-session call limits and cumulative numeric spend caps (e.g., max $25,000 per 60 seconds).
- **Tamper-Evident Audit Trail:** Append-only JSONL where each record commits to `prev_hash` + canonical SHA-256 of the decision and argument digest. `nexus-gate verify-audit` detects any edit, deletion, or reordering.
- **Sync & Async Decorator:** `@gate.protect()` works transparently on both synchronous and `async def` tool functions.
- **Zero Mandatory Dependencies:** Pure Python 3.10+ standard library (automatically uses PyYAML when installed).

---

## Real Benchmark Output

Measured with `nexus-gate bench examples/finance_agent_policy.yaml --tool wire_transfer --args '{"amount": 250, "recipient_email": "ap@acme-vendors.com", "memo": "bench"}' --iterations 5000` on Python 3.13:

```text
Nexus Gate Benchmark (5000 evaluations on 'finance-ops-agent-policy')
  min   : 0.0040 ms
  p50   : 0.0045 ms
  p95   : 0.0071 ms
  p99   : 0.0077 ms
  max   : 0.0341 ms
  rate  : 152,536 evals/sec
```

---

## Enterprise

Need distributed policy distribution, centralized CISO dashboards, SIEM streaming, SSO approval workflows, and multi-agent fleet governance? Explore **Nexus Enterprise** at **[https://defences.ai](https://defences.ai)**.

## License

Apache-2.0 — Copyright 2026 [Defences.ai](https://defences.ai).

---

## Enterprise, Nexus Pro Packs & Compliance

This repository ships the **Apache-2.0 open-core single-node engine**. For production multi-agent fleets and regulated enterprises, **Defences.ai** offers:

- **Nexus Runtime Pro:** Fleet-wide policy orchestration, distributed kill-switches, RBAC/SSO, and real-time SIEM/SOAR streaming.
- **Compliance & Audit Export Packs:** Automated evidence bundles mapped to **SOC2, ISO 42001, NIST AI RMF, and the EU AI Act**.
- **Enterprise Threat & Red-Team Feeds:** 250+ adversarial OWASP Agentic attack probes and continuous prompt/MCP threat signatures.

**Explore Defences.ai:** [https://defences.ai](https://defences.ai) · **Enterprise & Security Lab:** [info@defences.ai](mailto:info@defences.ai)
