"""Sub-millisecond deterministic PolicyEngine and @protect decorator."""

from __future__ import annotations

import functools
import inspect
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, TypeVar

from .audit import AuditLogger
from .policy import (
    Decision,
    Policy,
    PolicyRule,
    RateLimit,
    _to_number,
    load_policy,
)

F = TypeVar("F", bound=Callable[..., Any])


@dataclass(frozen=True)
class EvaluationResult:
    """Deterministic result of a single policy evaluation."""

    decision: Decision
    rule_id: str
    reason: str
    latency_us: float
    tool: str
    session_id: str = "default"
    violations: tuple[str, ...] = ()
    approved_by: str | None = None

    @property
    def latency_ms(self) -> float:
        return self.latency_us / 1000.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision.value,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "latency_us": round(self.latency_us, 3),
            "latency_ms": round(self.latency_ms, 4),
            "tool": self.tool,
            "session_id": self.session_id,
            "violations": list(self.violations),
            "approved_by": self.approved_by,
        }


class PolicyDeniedError(PermissionError):
    """Raised when Nexus Gate deterministically denies an agent tool call."""

    def __init__(self, result: EvaluationResult) -> None:
        self.result = result
        super().__init__(
            f"[DENY] tool={result.tool} rule={result.rule_id}: {result.reason}"
        )


class ApprovalRequiredError(PermissionError):
    """Raised when a tool call requires human approval and was not approved."""

    def __init__(self, result: EvaluationResult) -> None:
        self.result = result
        super().__init__(
            f"[REQUIRE_APPROVAL] tool={result.tool} rule={result.rule_id}: {result.reason}"
        )


class _SlidingWindowTracker:
    """Thread-safe sliding-window call rate and cumulative budget tracker."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._events: dict[tuple[str, str], deque[tuple[float, float]]] = defaultdict(
            deque
        )

    def check_and_record(
        self,
        key: tuple[str, str],
        limit: RateLimit,
        args: dict[str, Any],
        now: float | None = None,
    ) -> str | None:
        ts = time.monotonic() if now is None else now
        cutoff = ts - limit.window_seconds
        cost = 0.0
        if limit.max_budget is not None and limit.budget_arg:
            num = _to_number(args.get(limit.budget_arg))
            if num is not None and num > 0:
                cost = num

        with self._lock:
            q = self._events[key]
            while q and q[0][0] < cutoff:
                q.popleft()
            if len(q) >= limit.max_calls:
                return (
                    f"rate limit exceeded: {len(q)}/{limit.max_calls} calls "
                    f"within {limit.window_seconds}s window"
                )
            if limit.max_budget is not None:
                spent = sum(item[1] for item in q)
                if spent + cost > limit.max_budget:
                    return (
                        f"session budget exceeded on '{limit.budget_arg}': "
                        f"{spent + cost:.2f} > max_budget={limit.max_budget:.2f}"
                    )
            q.append((ts, cost))
            return None

    def reset(self) -> None:
        with self._lock:
            self._events.clear()


ApprovalCallback = Callable[[EvaluationResult, dict[str, Any]], bool]


class PolicyEngine:
    """Deterministic sub-millisecond policy evaluation & enforcement engine.

    Evaluation precedence (strictly deterministic):
      1. Session-level rate/budget limit -> DENY
      2. Matching DENY rules (explicit deny always wins) -> DENY
      3. Matching REQUIRE_APPROVAL rules -> REQUIRE_APPROVAL
      4. Matching ALLOW rules (with argument guardrails; any violation -> DENY)
      5. Policy default_effect (default: DENY for zero-trust safety)
    """

    def __init__(
        self,
        policy: Policy | str | Path | dict[str, Any],
        *,
        audit_log: AuditLogger | str | Path | None = None,
        approval_handler: ApprovalCallback | None = None,
    ) -> None:
        self.policy = policy if isinstance(policy, Policy) else load_policy(policy)
        if isinstance(audit_log, (str, Path)):
            self.audit_logger: AuditLogger | None = AuditLogger(audit_log)
        else:
            self.audit_logger = audit_log
        self.approval_handler = approval_handler
        self._tracker = _SlidingWindowTracker()

        # Pre-partition rules by priority tier for fast evaluation
        self._deny_rules = tuple(
            r for r in self.policy.rules if r.effect == Decision.DENY
        )
        self._approval_rules = tuple(
            r for r in self.policy.rules if r.effect == Decision.REQUIRE_APPROVAL
        )
        self._allow_rules = tuple(
            r for r in self.policy.rules if r.effect == Decision.ALLOW
        )

    def reset_rate_limits(self) -> None:
        """Clear in-memory rate/budget counters."""
        self._tracker.reset()

    def evaluate(
        self,
        tool: str,
        args: dict[str, Any] | None = None,
        *,
        session_id: str = "default",
        record_audit: bool = True,
        track_rate_limit: bool = True,
    ) -> EvaluationResult:
        """Evaluate a tool call against the policy and return an EvaluationResult."""
        t0 = time.perf_counter_ns()
        call_args = args if args is not None else {}

        decision, rule_id, reason, violations = self._evaluate_core(
            tool, call_args, session_id, track_rate_limit
        )

        latency_us = (time.perf_counter_ns() - t0) / 1000.0
        result = EvaluationResult(
            decision=decision,
            rule_id=rule_id,
            reason=reason,
            latency_us=latency_us,
            tool=tool,
            session_id=session_id,
            violations=tuple(violations),
        )

        if record_audit and self.audit_logger is not None:
            self.audit_logger.append(
                session_id=session_id,
                tool=tool,
                args=call_args,
                decision=result.decision.value,
                rule_id=result.rule_id,
                reason=result.reason,
                latency_us=result.latency_us,
            )

        return result

    def _evaluate_core(
        self,
        tool: str,
        args: dict[str, Any],
        session_id: str,
        track_rate_limit: bool,
    ) -> tuple[Decision, str, str, list[str]]:
        # 1. Explicit DENY rules (highest priority)
        for rule in self._deny_rules:
            if not rule.matches_tool(tool):
                continue
            triggered, reason, violations = self._check_trigger_rule(rule, args)
            if triggered:
                return Decision.DENY, rule.id, reason, violations

        # 2. Session-level rate & budget limits
        if track_rate_limit and self.policy.session_rate_limit is not None:
            rl_err = self._tracker.check_and_record(
                (session_id, "__session__"),
                self.policy.session_rate_limit,
                args,
            )
            if rl_err is not None:
                return Decision.DENY, "session_rate_limit", rl_err, [rl_err]

        # 3. Matching REQUIRE_APPROVAL rules
        for rule in self._approval_rules:
            if not rule.matches_tool(tool):
                continue
            triggered, reason, violations = self._check_trigger_rule(rule, args)
            if triggered:
                # Still enforce any attached arg guardrails: hard violations deny immediately
                if rule.args:
                    arg_viols = self._collect_arg_violations(rule, args)
                    if arg_viols:
                        return (
                            Decision.DENY,
                            rule.id,
                            "; ".join(arg_viols),
                            arg_viols,
                        )
                return Decision.REQUIRE_APPROVAL, rule.id, reason, violations

        # 4. Matching ALLOW rules (with argument guardrails & per-rule rate limits)
        for rule in self._allow_rules:
            if not rule.matches_tool(tool):
                continue
            if rule.when and not self._when_matches(rule, args):
                continue
            arg_viols = self._collect_arg_violations(rule, args)
            if arg_viols:
                return Decision.DENY, rule.id, "; ".join(arg_viols), arg_viols
            if track_rate_limit and rule.rate_limit is not None:
                rl_err = self._tracker.check_and_record(
                    (session_id, rule.id), rule.rate_limit, args
                )
                if rl_err is not None:
                    return Decision.DENY, rule.id, rl_err, [rl_err]
            return (
                Decision.ALLOW,
                rule.id,
                rule.description or f"Allowed by rule '{rule.id}'",
                [],
            )

        # 5. Default policy fallback (zero-trust DENY by default)
        return (
            self.policy.default_effect,
            "default_effect",
            f"No matching rule for tool '{tool}'; applied default_effect={self.policy.default_effect.value}",
            [],
        )

    @staticmethod
    def _when_matches(rule: PolicyRule, args: dict[str, Any]) -> bool:
        for arg_name, cond in rule.when.items():
            if not cond.matches(args.get(arg_name), arg_name in args):
                return False
        return True

    @staticmethod
    def _collect_arg_violations(rule: PolicyRule, args: dict[str, Any]) -> list[str]:
        violations: list[str] = []
        for arg_name, constraint in rule.args.items():
            violations.extend(
                constraint.check_violations(arg_name, args.get(arg_name), arg_name in args)
            )
        return violations

    def _check_trigger_rule(
        self, rule: PolicyRule, args: dict[str, Any]
    ) -> tuple[bool, str, list[str]]:
        # Conditional rule with 'when'
        if rule.when:
            if self._when_matches(rule, args):
                return (
                    True,
                    rule.description or f"Triggered rule '{rule.id}'",
                    [],
                )
            return False, "", []
        # DENY rule with 'args' triggers when any argument violates a constraint
        if rule.effect == Decision.DENY and rule.args:
            viols = self._collect_arg_violations(rule, args)
            if viols:
                return True, "; ".join(viols), viols
            return False, "", []
        # Unconditional rule matches every call to that tool
        return True, rule.description or f"Matched rule '{rule.id}'", []

    def enforce(
        self,
        tool: str,
        args: dict[str, Any] | None = None,
        *,
        session_id: str = "default",
    ) -> EvaluationResult:
        """Evaluate and enforce a tool call, raising on DENY or unapproved calls."""
        call_args = args if args is not None else {}
        result = self.evaluate(tool, call_args, session_id=session_id)

        if result.decision == Decision.ALLOW:
            return result

        if result.decision == Decision.DENY:
            raise PolicyDeniedError(result)

        # REQUIRE_APPROVAL
        if self.approval_handler is not None:
            approved = bool(self.approval_handler(result, call_args))
            if approved:
                return EvaluationResult(
                    decision=Decision.ALLOW,
                    rule_id=result.rule_id,
                    reason=f"Human-approved ({result.reason})",
                    latency_us=result.latency_us,
                    tool=result.tool,
                    session_id=result.session_id,
                    violations=result.violations,
                    approved_by="approval_handler",
                )
        raise ApprovalRequiredError(result)

    def protect(
        self,
        tool_name: str | None = None,
        *,
        session_id: str = "default",
    ) -> Callable[[F], F]:
        """Decorator to enforce Nexus Gate policy on any sync or async agent tool."""

        def decorator(func: F) -> F:
            resolved_name = tool_name or func.__name__
            sig = inspect.signature(func)

            def _bind_args(args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
                bound = sig.bind_partial(*args, **kwargs)
                bound.apply_defaults()
                return dict(bound.arguments)

            if inspect.iscoroutinefunction(func):

                @functools.wraps(func)
                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    call_args = _bind_args(args, kwargs)
                    self.enforce(resolved_name, call_args, session_id=session_id)
                    return await func(*args, **kwargs)

                return async_wrapper  # type: ignore[return-value]

            @functools.wraps(func)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                call_args = _bind_args(args, kwargs)
                self.enforce(resolved_name, call_args, session_id=session_id)
                return func(*args, **kwargs)

            return sync_wrapper  # type: ignore[return-value]

        return decorator

    def benchmark(
        self,
        tool: str,
        args: dict[str, Any] | None = None,
        *,
        iterations: int = 5000,
    ) -> dict[str, float]:
        """Measure pure policy evaluation latency distribution across N iterations."""
        call_args = args if args is not None else {}
        samples_us: list[float] = []
        t_start = time.perf_counter()
        for _ in range(iterations):
            res = self.evaluate(
                tool,
                call_args,
                record_audit=False,
                track_rate_limit=False,
            )
            samples_us.append(res.latency_us)
        elapsed_s = time.perf_counter() - t_start
        samples_us.sort()
        n = len(samples_us)

        def pct(p: float) -> float:
            idx = min(n - 1, int(p * n))
            return samples_us[idx] / 1000.0

        return {
            "iterations": float(iterations),
            "min_ms": samples_us[0] / 1000.0,
            "p50_ms": pct(0.50),
            "p95_ms": pct(0.95),
            "p99_ms": pct(0.99),
            "max_ms": samples_us[-1] / 1000.0,
            "ops_per_sec": iterations / elapsed_s if elapsed_s > 0 else 0.0,
        }
