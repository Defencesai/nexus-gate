"""60-second runnable quickstart demonstrating Nexus Gate in action."""

from pathlib import Path
import tempfile

from nexus_gate import (
    ApprovalRequiredError,
    PolicyDeniedError,
    PolicyEngine,
    verify_audit_log,
)

POLICY_PATH = Path(__file__).parent / "finance_agent_policy.yaml"


def main() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        audit_path = Path(tmpdir) / "agent_audit.jsonl"

        # 1. Initialize PolicyEngine with tamper-evident audit logging
        gate = PolicyEngine(POLICY_PATH, audit_log=audit_path)

        # 2. Wrap any Python/LangChain/OpenAI/MCP tool with @gate.protect
        @gate.protect(tool_name="wire_transfer", session_id="demo-session")
        def wire_transfer(amount: float, recipient_email: str, memo: str = "") -> str:
            return f"Transferred ${amount:,.2f} to {recipient_email} ({memo})"

        @gate.protect(tool_name="sql_query", session_id="demo-session")
        def sql_query(query: str) -> str:
            return f"Executed query: {query}"

        # Case A: Routine payment -> ALLOW
        print("[1]", wire_transfer(amount=250.00, recipient_email="ap@acme-vendors.com", memo="Invoice #401"))

        # Case B: High-value payment -> REQUIRE_APPROVAL
        try:
            wire_transfer(amount=4500.00, recipient_email="ap@acme-vendors.com", memo="Server rack")
        except ApprovalRequiredError as exc:
            print("[2] Blocked pending human approval:", exc)

        # Case C: SQL injection / destructive DROP -> DENY
        try:
            sql_query("DROP TABLE invoices;")
        except PolicyDeniedError as exc:
            print("[3] Deterministically denied:", exc)

        # Case D: Verify cryptographic hash-chained audit trail
        verification = verify_audit_log(audit_path)
        print(
            f"[4] Audit log verified: valid={verification.valid}, "
            f"records={verification.records_checked}, head={verification.head_hash[:16]}..."
        )


if __name__ == "__main__":
    main()
