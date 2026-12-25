"""Comprehensive test suite for nexus-gate."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from nexus_gate import (
    ApprovalRequiredError,
    AuditLogger,
    Decision,
    PolicyDeniedError,
    PolicyEngine,
    PolicyValidationError,
    load_policy,
    validate_policy,
    verify_audit_log,
)
from nexus_gate.cli import main as cli_main

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"
FINANCE_POLICY = EXAMPLES_DIR / "finance_agent_policy.yaml"
DEVOPS_POLICY = EXAMPLES_DIR / "devops_agent_policy.yaml"


def test_load_and_validate_example_policies() -> None:
    assert validate_policy(FINANCE_POLICY) == []
    assert validate_policy(DEVOPS_POLICY) == []
    pol = load_policy(FINANCE_POLICY)
    assert pol.name == "finance-ops-agent-policy"
    assert pol.default_effect == Decision.DENY
    assert len(pol.rules) == 5


def test_invalid_policy_raises_validation_error() -> None:
    with pytest.raises(PolicyValidationError) as exc_info:
        load_policy({"name": "", "rules": [{"id": "r1", "tools": ["t"], "effect": "MAYBE"}]})
    assert len(exc_info.value.errors) >= 2


def test_allow_deny_and_require_approval() -> None:
    engine = PolicyEngine(FINANCE_POLICY)

    # Routine payment allowed
    r_allow = engine.evaluate(
        "wire_transfer",
        {"amount": 400, "recipient_email": "billing@acme-vendors.com", "memo": "Q4"},
    )
    assert r_allow.decision == Decision.ALLOW
    assert r_allow.rule_id == "allow-small-payments"

    # High-value payment requires approval
    r_app = engine.evaluate(
        "wire_transfer",
        {"amount": 5000, "recipient_email": "billing@acme-vendors.com"},
    )
    assert r_app.decision == Decision.REQUIRE_APPROVAL
    assert r_app.rule_id == "approve-high-value-wire"

    # Destructive SQL denied even though sql_query has an ALLOW rule
    r_deny = engine.evaluate("sql_query", {"query": "DROP TABLE customers;"})
    assert r_deny.decision == Decision.DENY
    assert r_deny.rule_id == "deny-destructive-sql"


def test_argument_constraints_domain_path_regex_length_numeric() -> None:
    engine = PolicyEngine(FINANCE_POLICY)

    # Disallowed recipient domain -> DENY
    r_dom = engine.evaluate(
        "wire_transfer",
        {"amount": 100, "recipient_email": "attacker@evil.example"},
    )
    assert r_dom.decision == Decision.DENY
    assert any("allowed_domains" in v for v in r_dom.violations)

    # Subdomain wildcard match -> ALLOW
    r_sub = engine.evaluate(
        "wire_transfer",
        {"amount": 100, "recipient_email": "ops@eu.trusted-bank.com"},
    )
    assert r_sub.decision == Decision.ALLOW

    # Denied path traversal -> DENY
    r_path = engine.evaluate("read_file", {"path": "/tmp/../etc/passwd"})
    assert r_path.decision == Decision.DENY
    assert r_path.rule_id == "deny-sensitive-files"

    # Exceeds max_length -> DENY
    r_len = engine.evaluate(
        "wire_transfer",
        {"amount": 50, "recipient_email": "a@acme-vendors.com", "memo": "x" * 250},
    )
    assert r_len.decision == Decision.DENY
    assert any("max_length" in v for v in r_len.violations)

    # Below min_value -> DENY
    r_min = engine.evaluate(
        "wire_transfer",
        {"amount": -5, "recipient_email": "a@acme-vendors.com"},
    )
    assert r_min.decision == Decision.DENY

    # Exceeds hard cap on approval rule -> DENY immediately
    r_cap = engine.evaluate(
        "wire_transfer",
        {"amount": 90000, "recipient_email": "a@acme-vendors.com"},
    )
    assert r_cap.decision == Decision.DENY


def test_default_deny_for_unknown_tool() -> None:
    engine = PolicyEngine(FINANCE_POLICY)
    res = engine.evaluate("unknown_dangerous_tool", {"x": 1})
    assert res.decision == Decision.DENY
    assert res.rule_id == "default_effect"


def test_protect_decorator_sync_and_async_with_approval_callback() -> None:
    approvals: list[str] = []

    def approve_under_10k(result, args) -> bool:
        approvals.append(result.tool)
        return float(args.get("amount", 0)) <= 10000

    gate = PolicyEngine(FINANCE_POLICY, approval_handler=approve_under_10k)

    @gate.protect(tool_name="wire_transfer")
    def pay(amount: float, recipient_email: str) -> str:
        return f"paid:{amount}"

    assert pay(500, "ap@acme-vendors.com") == "paid:500"
    assert pay(4000, "ap@acme-vendors.com") == "paid:4000"
    assert approvals == ["wire_transfer"]

    with pytest.raises(ApprovalRequiredError):
        pay(20000, "ap@acme-vendors.com")

    @gate.protect(tool_name="sql_query")
    async def run_sql(query: str) -> str:
        return f"ok:{query}"

    assert asyncio.run(run_sql("SELECT id FROM ledger")) == "ok:SELECT id FROM ledger"
    with pytest.raises(PolicyDeniedError):
        asyncio.run(run_sql("DELETE FROM ledger"))


def test_rate_limit_and_session_budget() -> None:
    policy = {
        "name": "budget-test",
        "default_effect": "DENY",
        "session_rate_limit": {
            "max_calls": 3,
            "window_seconds": 60,
            "max_budget": 100,
            "budget_arg": "amount",
        },
        "rules": [
            {"id": "allow-pay", "tools": ["pay"], "effect": "ALLOW"},
        ],
    }
    engine = PolicyEngine(policy)
    assert engine.evaluate("pay", {"amount": 40}, session_id="s1").decision == Decision.ALLOW
    assert engine.evaluate("pay", {"amount": 40}, session_id="s1").decision == Decision.ALLOW
    # Next call pushes cumulative budget to 120 > 100 -> DENY
    res = engine.evaluate("pay", {"amount": 40}, session_id="s1")
    assert res.decision == Decision.DENY
    assert "budget exceeded" in res.reason

    # Separate session is isolated
    assert engine.evaluate("pay", {"amount": 40}, session_id="s2").decision == Decision.ALLOW


def test_audit_log_hash_chain_and_tamper_detection(tmp_path: Path) -> None:
    audit_file = tmp_path / "audit.jsonl"
    engine = PolicyEngine(FINANCE_POLICY, audit_log=audit_file)

    engine.evaluate("sql_query", {"query": "SELECT 1"})
    engine.evaluate("sql_query", {"query": "DROP TABLE users"})
    engine.evaluate(
        "wire_transfer",
        {"amount": 2500, "recipient_email": "ap@acme-vendors.com"},
    )

    ok = verify_audit_log(audit_file)
    assert ok.valid is True
    assert ok.records_checked == 3

    # Tamper with record #2 decision from DENY to ALLOW
    lines = audit_file.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[1])
    tampered["decision"] = "ALLOW"
    lines[1] = json.dumps(tampered, sort_keys=True, separators=(",", ":"))
    audit_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    bad = verify_audit_log(audit_file)
    assert bad.valid is False
    assert bad.first_error is not None
    assert "tampered record_hash" in bad.first_error


def test_cli_commands_and_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    audit_file = tmp_path / "cli_audit.jsonl"

    assert cli_main(["validate", str(FINANCE_POLICY)]) == 0
    assert (
        cli_main(
            [
                "eval",
                str(FINANCE_POLICY),
                "--tool",
                "wire_transfer",
                "--args",
                '{"amount": 200, "recipient_email": "ap@acme-vendors.com"}',
                "--audit-log",
                str(audit_file),
            ]
        )
        == 0
    )
    assert (
        cli_main(
            [
                "eval",
                str(FINANCE_POLICY),
                "--tool",
                "wire_transfer",
                "--args",
                '{"amount": 5000, "recipient_email": "ap@acme-vendors.com"}',
                "--audit-log",
                str(audit_file),
            ]
        )
        == 2
    )
    assert (
        cli_main(
            [
                "eval",
                str(FINANCE_POLICY),
                "--tool",
                "sql_query",
                "--args",
                '{"query": "DROP TABLE audit"}',
                "--audit-log",
                str(audit_file),
            ]
        )
        == 1
    )
    assert cli_main(["verify-audit", str(audit_file)]) == 0
    assert cli_main(["bench", str(FINANCE_POLICY), "--iterations", "500"]) == 0
    captured = capsys.readouterr()
    assert "VERIFIED: 3 audit records intact" in captured.out
    assert "p99" in captured.out


def test_sub_millisecond_latency_benchmark() -> None:
    engine = PolicyEngine(FINANCE_POLICY)
    stats = engine.benchmark(
        "wire_transfer",
        {"amount": 250, "recipient_email": "ap@acme-vendors.com", "memo": "bench"},
        iterations=2000,
    )
    assert stats["p50_ms"] < 1.0
    assert stats["p99_ms"] < 1.0
