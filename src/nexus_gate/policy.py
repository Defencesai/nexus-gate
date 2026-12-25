"""Declarative policy schema, loader, and validator for Nexus Gate."""

from __future__ import annotations

import fnmatch
import os
import posixpath
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ._yaml import load_yaml_or_json


class Decision(str, Enum):
    """Deterministic enforcement outcomes."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class PolicyValidationError(ValueError):
    """Raised when a policy file or dictionary fails schema validation."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__("Invalid Nexus Gate policy:\n- " + "\n- ".join(errors))


@dataclass(frozen=True)
class ArgConstraint:
    """Argument-level deterministic guardrail constraints."""

    max_value: float | None = None
    min_value: float | None = None
    regex_deny: tuple[str, ...] = ()
    regex_allow: tuple[str, ...] = ()
    allowed_domains: tuple[str, ...] = ()
    denied_paths: tuple[str, ...] = ()
    max_length: int | None = None
    required: bool = False
    _compiled_deny: tuple[re.Pattern[str], ...] = field(
        default=(), repr=False, compare=False
    )
    _compiled_allow: tuple[re.Pattern[str], ...] = field(
        default=(), repr=False, compare=False
    )

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ArgConstraint:
        r_deny = tuple(_as_str_list(raw.get("regex_deny")))
        r_allow = tuple(_as_str_list(raw.get("regex_allow")))
        domains = tuple(d.lower().strip() for d in _as_str_list(raw.get("allowed_domains")))
        paths = tuple(_as_str_list(raw.get("denied_paths")))
        return cls(
            max_value=_opt_float(raw.get("max_value")),
            min_value=_opt_float(raw.get("min_value")),
            regex_deny=r_deny,
            regex_allow=r_allow,
            allowed_domains=domains,
            denied_paths=paths,
            max_length=_opt_int(raw.get("max_length")),
            required=bool(raw.get("required", False)),
            _compiled_deny=tuple(re.compile(p) for p in r_deny),
            _compiled_allow=tuple(re.compile(p) for p in r_allow),
        )

    def check_violations(self, arg_name: str, value: Any, present: bool) -> list[str]:
        """Return list of guardrail violation strings (empty means compliant)."""
        if not present or value is None:
            if self.required:
                return [f"argument '{arg_name}' is required"]
            return []

        violations: list[str] = []

        if self.max_value is not None or self.min_value is not None:
            num = _to_number(value)
            if num is None:
                violations.append(
                    f"argument '{arg_name}' must be numeric (got {type(value).__name__})"
                )
            else:
                if self.max_value is not None and num > self.max_value:
                    violations.append(
                        f"argument '{arg_name}'={num} exceeds max_value={self.max_value}"
                    )
                if self.min_value is not None and num < self.min_value:
                    violations.append(
                        f"argument '{arg_name}'={num} is below min_value={self.min_value}"
                    )

        text = value if isinstance(value, str) else str(value)

        if self.max_length is not None and len(text) > self.max_length:
            violations.append(
                f"argument '{arg_name}' length {len(text)} exceeds max_length={self.max_length}"
            )

        for pat in self._compiled_deny:
            if pat.search(text):
                violations.append(
                    f"argument '{arg_name}' matched denied pattern /{pat.pattern}/"
                )

        if self._compiled_allow:
            if not any(pat.search(text) for pat in self._compiled_allow):
                violations.append(
                    f"argument '{arg_name}' did not match any allowed regex pattern"
                )

        if self.allowed_domains:
            host = _extract_domain(text)
            if not host or not _domain_allowed(host, self.allowed_domains):
                violations.append(
                    f"argument '{arg_name}' domain '{host or text}' is not in allowed_domains"
                )

        if self.denied_paths:
            if _path_denied(text, self.denied_paths):
                violations.append(
                    f"argument '{arg_name}' path '{text}' matches denied_paths"
                )

        return violations


@dataclass(frozen=True)
class WhenCondition:
    """Trigger condition for DENY or REQUIRE_APPROVAL rules."""

    gt: float | None = None
    gte: float | None = None
    lt: float | None = None
    lte: float | None = None
    equals: Any = None
    has_equals: bool = False
    in_values: tuple[Any, ...] = ()
    regex: str | None = None
    _compiled_regex: re.Pattern[str] | None = field(
        default=None, repr=False, compare=False
    )

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> WhenCondition:
        regex = raw.get("regex")
        has_eq = "equals" in raw
        in_vals = tuple(raw.get("in", ())) if raw.get("in") is not None else ()
        return cls(
            gt=_opt_float(raw.get("gt")),
            gte=_opt_float(raw.get("gte")),
            lt=_opt_float(raw.get("lt")),
            lte=_opt_float(raw.get("lte")),
            equals=raw.get("equals"),
            has_equals=has_eq,
            in_values=in_vals,
            regex=regex,
            _compiled_regex=re.compile(regex) if regex else None,
        )

    def matches(self, value: Any, present: bool) -> bool:
        if not present or value is None:
            return False
        if self.gt is not None:
            num = _to_number(value)
            if num is None or not (num > self.gt):
                return False
        if self.gte is not None:
            num = _to_number(value)
            if num is None or not (num >= self.gte):
                return False
        if self.lt is not None:
            num = _to_number(value)
            if num is None or not (num < self.lt):
                return False
        if self.lte is not None:
            num = _to_number(value)
            if num is None or not (num <= self.lte):
                return False
        if self.has_equals and value != self.equals:
            return False
        if self.in_values and value not in self.in_values:
            return False
        if self._compiled_regex is not None:
            text = value if isinstance(value, str) else str(value)
            if not self._compiled_regex.search(text):
                return False
        return True


@dataclass(frozen=True)
class RateLimit:
    """Per-session call rate and optional cumulative numeric budget limit."""

    max_calls: int
    window_seconds: float = 60.0
    max_budget: float | None = None
    budget_arg: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> RateLimit:
        return cls(
            max_calls=int(raw["max_calls"]),
            window_seconds=float(raw.get("window_seconds", 60.0)),
            max_budget=_opt_float(raw.get("max_budget")),
            budget_arg=raw.get("budget_arg"),
        )


@dataclass(frozen=True)
class PolicyRule:
    """Single deterministic rule matching one or more tools."""

    id: str
    tools: tuple[str, ...]
    effect: Decision
    description: str = ""
    args: dict[str, ArgConstraint] = field(default_factory=dict)
    when: dict[str, WhenCondition] = field(default_factory=dict)
    rate_limit: RateLimit | None = None
    _compiled_tools: tuple[re.Pattern[str], ...] = field(
        default=(), repr=False, compare=False
    )

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> PolicyRule:
        tools_raw = raw.get("tools")
        if isinstance(tools_raw, str):
            tools = (tools_raw,)
        else:
            tools = tuple(_as_str_list(tools_raw))
        compiled = tuple(_compile_tool_pattern(t) for t in tools)
        effect = Decision(str(raw["effect"]).upper())
        args_map = {
            k: ArgConstraint.from_dict(v)
            for k, v in (raw.get("args") or {}).items()
        }
        when_map = {
            k: WhenCondition.from_dict(v)
            for k, v in (raw.get("when") or {}).items()
        }
        rl = RateLimit.from_dict(raw["rate_limit"]) if raw.get("rate_limit") else None
        return cls(
            id=str(raw["id"]),
            tools=tools,
            effect=effect,
            description=str(raw.get("description", "")),
            args=args_map,
            when=when_map,
            rate_limit=rl,
            _compiled_tools=compiled,
        )

    def matches_tool(self, tool_name: str) -> bool:
        return any(p.match(tool_name) is not None for p in self._compiled_tools)


@dataclass(frozen=True)
class Policy:
    """Top-level declarative agent policy."""

    version: str
    name: str
    default_effect: Decision = Decision.DENY
    session_rate_limit: RateLimit | None = None
    rules: tuple[PolicyRule, ...] = ()
    description: str = ""

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Policy:
        errors = validate_policy_dict(raw)
        if errors:
            raise PolicyValidationError(errors)
        default_eff = Decision(str(raw.get("default_effect", "DENY")).upper())
        srl = (
            RateLimit.from_dict(raw["session_rate_limit"])
            if raw.get("session_rate_limit")
            else None
        )
        rules = tuple(PolicyRule.from_dict(r) for r in (raw.get("rules") or []))
        return cls(
            version=str(raw.get("version", "1.0")),
            name=str(raw.get("name", "unnamed-policy")),
            description=str(raw.get("description", "")),
            default_effect=default_eff,
            session_rate_limit=srl,
            rules=rules,
        )


def validate_policy_dict(raw: Any) -> list[str]:
    """Validate a raw policy dictionary and return a list of error strings."""
    errors: list[str] = []
    if not isinstance(raw, dict):
        return ["Policy root must be a YAML/JSON mapping"]

    if not raw.get("name") or not isinstance(raw.get("name"), str):
        errors.append("Missing or invalid string field 'name'")

    default_eff = str(raw.get("default_effect", "DENY")).upper()
    if default_eff not in {d.value for d in Decision}:
        errors.append(
            f"Invalid 'default_effect': {default_eff!r} (expected ALLOW, DENY, or REQUIRE_APPROVAL)"
        )

    if "session_rate_limit" in raw and raw["session_rate_limit"] is not None:
        errors.extend(_validate_rate_limit(raw["session_rate_limit"], "session_rate_limit"))

    rules = raw.get("rules")
    if not isinstance(rules, list) or len(rules) == 0:
        errors.append("Field 'rules' must be a non-empty list")
        return errors

    seen_ids: set[str] = set()
    for idx, rule in enumerate(rules):
        prefix = f"rules[{idx}]"
        if not isinstance(rule, dict):
            errors.append(f"{prefix} must be a mapping")
            continue
        rid = rule.get("id")
        if not rid or not isinstance(rid, str):
            errors.append(f"{prefix}.id must be a non-empty string")
        elif rid in seen_ids:
            errors.append(f"Duplicate rule id: {rid!r}")
        else:
            seen_ids.add(rid)

        tools = rule.get("tools")
        if isinstance(tools, str):
            tools = [tools]
        if not isinstance(tools, list) or not tools or not all(isinstance(t, str) for t in tools):
            errors.append(f"{prefix}.tools must be a non-empty string or list of strings")
        else:
            for t in tools:
                if t.startswith("re:"):
                    try:
                        re.compile(t[3:])
                    except re.error as exc:
                        errors.append(f"{prefix}.tools invalid regex {t!r}: {exc}")

        eff = str(rule.get("effect", "")).upper()
        if eff not in {d.value for d in Decision}:
            errors.append(
                f"{prefix}.effect must be ALLOW, DENY, or REQUIRE_APPROVAL (got {eff!r})"
            )

        if "args" in rule and rule["args"] is not None:
            if not isinstance(rule["args"], dict):
                errors.append(f"{prefix}.args must be a mapping")
            else:
                for arg_k, constraint in rule["args"].items():
                    if not isinstance(constraint, dict):
                        errors.append(f"{prefix}.args.{arg_k} must be a mapping")
                        continue
                    for reg_field in ("regex_deny", "regex_allow"):
                        for pat in _as_str_list(constraint.get(reg_field)):
                            try:
                                re.compile(pat)
                            except re.error as exc:
                                errors.append(
                                    f"{prefix}.args.{arg_k}.{reg_field} invalid regex {pat!r}: {exc}"
                                )

        if "when" in rule and rule["when"] is not None:
            if not isinstance(rule["when"], dict):
                errors.append(f"{prefix}.when must be a mapping")
            else:
                for wk, cond in rule["when"].items():
                    if not isinstance(cond, dict):
                        errors.append(f"{prefix}.when.{wk} must be a mapping")
                    elif cond.get("regex"):
                        try:
                            re.compile(str(cond["regex"]))
                        except re.error as exc:
                            errors.append(
                                f"{prefix}.when.{wk}.regex invalid: {exc}"
                            )

        if "rate_limit" in rule and rule["rate_limit"] is not None:
            errors.extend(_validate_rate_limit(rule["rate_limit"], f"{prefix}.rate_limit"))

    return errors


def _validate_rate_limit(raw: Any, label: str) -> list[str]:
    errs: list[str] = []
    if not isinstance(raw, dict):
        return [f"{label} must be a mapping"]
    mc = raw.get("max_calls")
    if not isinstance(mc, int) or mc <= 0:
        errs.append(f"{label}.max_calls must be a positive integer")
    ws = raw.get("window_seconds", 60.0)
    if _to_number(ws) is None or float(ws) <= 0:
        errs.append(f"{label}.window_seconds must be a positive number")
    if raw.get("max_budget") is not None:
        if _to_number(raw["max_budget"]) is None or float(raw["max_budget"]) < 0:
            errs.append(f"{label}.max_budget must be a non-negative number")
        if not raw.get("budget_arg"):
            errs.append(f"{label}.budget_arg is required when max_budget is set")
    return errs


def load_policy(source: str | Path | dict[str, Any]) -> Policy:
    """Load and validate a Policy from a YAML/JSON file path or dict."""
    if isinstance(source, dict):
        return Policy.from_dict(source)
    path = Path(source)
    raw = load_yaml_or_json(path.read_text(encoding="utf-8"))
    return Policy.from_dict(raw)


def validate_policy(source: str | Path | dict[str, Any]) -> list[str]:
    """Validate a policy file or dict; returns an empty list if valid."""
    if isinstance(source, dict):
        return validate_policy_dict(source)
    path = Path(source)
    try:
        raw = load_yaml_or_json(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"Failed to parse policy file: {exc}"]
    return validate_policy_dict(raw)


def _compile_tool_pattern(pattern: str) -> re.Pattern[str]:
    if pattern.startswith("re:"):
        return re.compile(pattern[3:])
    return re.compile(fnmatch.translate(pattern))


def _as_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    return [str(value)]


def _opt_float(val: Any) -> float | None:
    if val is None:
        return None
    return float(val)


def _opt_int(val: Any) -> int | None:
    if val is None:
        return None
    return int(val)


def _to_number(val: Any) -> float | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, str):
        try:
            return float(val.strip())
        except ValueError:
            return None
    return None


def _extract_domain(text: str) -> str:
    s = text.strip()
    if not s:
        return ""
    if "://" in s:
        parsed = urlparse(s)
        return (parsed.hostname or "").lower()
    if "@" in s and "/" not in s:
        return s.rsplit("@", 1)[-1].lower()
    # Bare host or host/path
    host = s.split("/", 1)[0].split(":", 1)[0]
    return host.lower()


def _domain_allowed(host: str, allowed: tuple[str, ...]) -> bool:
    for pattern in allowed:
        if pattern.startswith("*."):
            suffix = pattern[1:]  # .example.com
            if host.endswith(suffix) and len(host) > len(suffix):
                return True
        elif host == pattern:
            return True
    return False


def _path_denied(raw_path: str, denied: tuple[str, ...]) -> bool:
    # Normalize slashes and collapse .. traversal segments
    cleaned = raw_path.replace("\\", "/").strip()
    expanded = os.path.expanduser(cleaned) if cleaned.startswith("~") else cleaned
    norm = posixpath.normpath(expanded)
    candidates = {cleaned, expanded, norm}
    for cand in candidates:
        for pat in denied:
            pat_clean = pat.replace("\\", "/")
            pat_exp = os.path.expanduser(pat_clean) if pat_clean.startswith("~") else pat_clean
            if fnmatch.fnmatch(cand, pat_clean) or fnmatch.fnmatch(cand, pat_exp):
                return True
            if cand.startswith(pat_clean.rstrip("*")) and pat_clean.endswith("*"):
                return True
            if cand.startswith(pat_exp.rstrip("*")) and pat_exp.endswith("*"):
                return True
    return False
