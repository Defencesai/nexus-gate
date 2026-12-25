"""Command-line interface for Nexus Gate."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from .audit import verify_audit_log
from .engine import PolicyEngine
from .policy import Decision, load_policy, validate_policy


def _cmd_validate(args: argparse.Namespace) -> int:
    errors = validate_policy(args.policy)
    if errors:
        if args.json:
            print(json.dumps({"valid": False, "errors": errors}, indent=2))
        else:
            print(f"INVALID policy: {args.policy}", file=sys.stderr)
            for err in errors:
                print(f"  - {err}", file=sys.stderr)
        return 1

    policy = load_policy(args.policy)
    if args.json:
        print(
            json.dumps(
                {
                    "valid": True,
                    "name": policy.name,
                    "version": policy.version,
                    "default_effect": policy.default_effect.value,
                    "rules": len(policy.rules),
                },
                indent=2,
            )
        )
    else:
        print(
            f"VALID policy '{policy.name}' v{policy.version} "
            f"({len(policy.rules)} rules, default={policy.default_effect.value})"
        )
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    try:
        call_args = json.loads(args.args) if args.args else {}
    except json.JSONDecodeError as exc:
        print(f"Error: invalid --args JSON: {exc}", file=sys.stderr)
        return 1

    if not isinstance(call_args, dict):
        print("Error: --args must decode to a JSON object", file=sys.stderr)
        return 1

    engine = PolicyEngine(args.policy, audit_log=args.audit_log)
    result = engine.evaluate(args.tool, call_args, session_id=args.session)

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(
            f"Decision : {result.decision.value}\n"
            f"Tool     : {result.tool}\n"
            f"Rule     : {result.rule_id}\n"
            f"Reason   : {result.reason}\n"
            f"Latency  : {result.latency_ms:.4f} ms ({result.latency_us:.1f} us)"
        )

    if result.decision == Decision.ALLOW:
        return 0
    if result.decision == Decision.REQUIRE_APPROVAL:
        return 2
    return 1


def _cmd_bench(args: argparse.Namespace) -> int:
    engine = PolicyEngine(args.policy)
    tool = args.tool or (engine.policy.rules[0].tools[0].replace("*", "sample"))
    call_args = json.loads(args.args) if args.args else {}
    stats = engine.benchmark(tool, call_args, iterations=args.iterations)

    if args.json:
        print(json.dumps(stats, indent=2))
    else:
        print(
            f"Nexus Gate Benchmark ({int(stats['iterations'])} evaluations on '{engine.policy.name}')\n"
            f"  min   : {stats['min_ms']:.4f} ms\n"
            f"  p50   : {stats['p50_ms']:.4f} ms\n"
            f"  p95   : {stats['p95_ms']:.4f} ms\n"
            f"  p99   : {stats['p99_ms']:.4f} ms\n"
            f"  max   : {stats['max_ms']:.4f} ms\n"
            f"  rate  : {stats['ops_per_sec']:,.0f} evals/sec"
        )
    return 0


def _cmd_verify_audit(args: argparse.Namespace) -> int:
    res = verify_audit_log(args.audit_file)
    if args.json:
        print(
            json.dumps(
                {
                    "valid": res.valid,
                    "records_checked": res.records_checked,
                    "head_hash": res.head_hash,
                    "first_error": res.first_error,
                },
                indent=2,
            )
        )
    else:
        if res.valid:
            print(
                f"VERIFIED: {res.records_checked} audit records intact "
                f"(head={res.head_hash[:16]}...)"
            )
        else:
            print(f"TAMPER DETECTED: {res.first_error}", file=sys.stderr)
    return 0 if res.valid else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nexus-gate",
        description="Deterministic sub-millisecond policy engine for AI agents (Defences.ai).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate a YAML or JSON policy file")
    p_val.add_argument("policy", help="Path to policy file")
    p_val.add_argument("--json", action="store_true", help="Emit JSON output")
    p_val.set_defaults(func=_cmd_validate)

    p_eval = sub.add_parser(
        "eval",
        help="Evaluate a tool call (exit 0=ALLOW, 1=DENY, 2=REQUIRE_APPROVAL)",
    )
    p_eval.add_argument("policy", help="Path to policy file")
    p_eval.add_argument("--tool", required=True, help="Tool name")
    p_eval.add_argument("--args", default="{}", help="JSON object of tool arguments")
    p_eval.add_argument("--session", default="cli", help="Session identifier")
    p_eval.add_argument("--audit-log", default=None, help="Optional JSONL audit log path")
    p_eval.add_argument("--json", action="store_true", help="Emit JSON output")
    p_eval.set_defaults(func=_cmd_eval)

    p_bench = sub.add_parser("bench", help="Benchmark policy evaluation latency")
    p_bench.add_argument("policy", help="Path to policy file")
    p_bench.add_argument("--iterations", type=int, default=5000, help="Number of evaluations")
    p_bench.add_argument("--tool", default=None, help="Tool name to evaluate")
    p_bench.add_argument("--args", default="{}", help="JSON object of tool arguments")
    p_bench.add_argument("--json", action="store_true", help="Emit JSON output")
    p_bench.set_defaults(func=_cmd_bench)

    p_aud = sub.add_parser(
        "verify-audit", help="Verify SHA-256 hash-chain integrity of an audit log"
    )
    p_aud.add_argument("audit_file", help="Path to JSONL audit log")
    p_aud.add_argument("--json", action="store_true", help="Emit JSON output")
    p_aud.set_defaults(func=_cmd_verify_audit)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    ns = parser.parse_args(argv)
    return int(ns.func(ns))


if __name__ == "__main__":
    raise SystemExit(main())
