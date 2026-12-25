"""Tamper-evident SHA-256 hash-chained JSONL audit trail for Nexus Gate."""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class AuditRecord:
    """Single immutable, hash-chained audit entry."""

    seq: int
    timestamp_utc: str
    session_id: str
    tool: str
    args_sha256: str
    decision: str
    rule_id: str
    reason: str
    latency_us: float
    prev_hash: str
    record_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "timestamp_utc": self.timestamp_utc,
            "session_id": self.session_id,
            "tool": self.tool,
            "args_sha256": self.args_sha256,
            "decision": self.decision,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "latency_us": self.latency_us,
            "prev_hash": self.prev_hash,
            "record_hash": self.record_hash,
        }


@dataclass(frozen=True)
class AuditVerificationResult:
    """Outcome of verifying a hash-chained JSONL audit log."""

    valid: bool
    records_checked: int
    first_error: str | None = None
    head_hash: str = GENESIS_HASH


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def compute_args_hash(args: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(args).encode("utf-8")).hexdigest()


def compute_record_hash(payload: dict[str, Any]) -> str:
    body = {k: v for k, v in payload.items() if k != "record_hash"}
    return hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()


class AuditLogger:
    """Thread-safe append-only SHA-256 hash-chained JSONL audit logger."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._seq = 0
        self._last_hash = GENESIS_HASH
        self._resume_if_exists()

    def _resume_if_exists(self) -> None:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return
        last_line = ""
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last_line = line.strip()
        if last_line:
            data = json.loads(last_line)
            self._seq = int(data["seq"])
            self._last_hash = str(data["record_hash"])

    def append(
        self,
        *,
        session_id: str,
        tool: str,
        args: dict[str, Any],
        decision: str,
        rule_id: str,
        reason: str,
        latency_us: float,
    ) -> AuditRecord:
        with self._lock:
            self._seq += 1
            payload: dict[str, Any] = {
                "seq": self._seq,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "session_id": session_id,
                "tool": tool,
                "args_sha256": compute_args_hash(args),
                "decision": decision,
                "rule_id": rule_id,
                "reason": reason,
                "latency_us": round(latency_us, 3),
                "prev_hash": self._last_hash,
            }
            rec_hash = compute_record_hash(payload)
            payload["record_hash"] = rec_hash
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(_canonical_json(payload) + "\n")
            self._last_hash = rec_hash
            return AuditRecord(**payload)


def verify_audit_log(path: str | Path) -> AuditVerificationResult:
    """Verify hash-chain integrity of an audit JSONL file."""
    log_path = Path(path)
    if not log_path.exists():
        return AuditVerificationResult(
            valid=False, records_checked=0, first_error=f"File not found: {log_path}"
        )

    expected_prev = GENESIS_HASH
    expected_seq = 1
    checked = 0

    with log_path.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                data = json.loads(stripped)
            except json.JSONDecodeError as exc:
                return AuditVerificationResult(
                    valid=False,
                    records_checked=checked,
                    first_error=f"Line {line_no}: invalid JSON ({exc})",
                    head_hash=expected_prev,
                )

            if data.get("seq") != expected_seq:
                return AuditVerificationResult(
                    valid=False,
                    records_checked=checked,
                    first_error=(
                        f"Line {line_no}: sequence mismatch "
                        f"(expected {expected_seq}, got {data.get('seq')})"
                    ),
                    head_hash=expected_prev,
                )

            if data.get("prev_hash") != expected_prev:
                return AuditVerificationResult(
                    valid=False,
                    records_checked=checked,
                    first_error=(
                        f"Line {line_no}: broken chain prev_hash "
                        f"(expected {expected_prev[:12]}..., got {str(data.get('prev_hash'))[:12]}...)"
                    ),
                    head_hash=expected_prev,
                )

            recomputed = compute_record_hash(data)
            if data.get("record_hash") != recomputed:
                return AuditVerificationResult(
                    valid=False,
                    records_checked=checked,
                    first_error=(
                        f"Line {line_no}: tampered record_hash "
                        f"(expected {recomputed[:12]}..., got {str(data.get('record_hash'))[:12]}...)"
                    ),
                    head_hash=expected_prev,
                )

            expected_prev = recomputed
            expected_seq += 1
            checked += 1

    return AuditVerificationResult(
        valid=True, records_checked=checked, head_hash=expected_prev
    )
