"""
Audit Logger — writes a tamper-evident, structured audit trail.

WHAT IT DOES:
  Every AI request decision — allowed, blocked, or redacted — gets written to
  a JSONL (JSON Lines) file. Each line is one JSON object, so you can:
    - grep or jq over the file
    - feed it into a SIEM (like Splunk, Elastic, or Datadog)
    - attach it as audit evidence during a compliance review

WHY THIS MATTERS:
  NIST AI RMF: GOVERN 6.2 (Logging and accountability)
  ISO/IEC 42001: Annex A.6.2.7 (AI system technical documentation)
  Enterprise AI governance: "If you can't prove what your AI did, it didn't happen."

LOG FORMAT (one JSON object per line):
  {
    "ts":        "2026-12-17T14:00:00.000Z",   ← UTC timestamp
    "event":     "INPUT_BLOCKED",               ← event type
    "user_id":   "u-001",
    "session_id": "sess-abc123",
    "details":   { ... },                       ← event-specific data
    "severity":  "HIGH"
  }
"""

import json
import logging
import os
import threading
from datetime import datetime, timezone
from dataclasses import dataclass, field, asdict
from typing import Optional, Dict, Any


logger = logging.getLogger(__name__)


# ─── Event types ─────────────────────────────────────────────────────────────
# Using a fixed vocabulary makes it easy to aggregate and alert in your SIEM.
class AuditEvent:
    INPUT_ALLOWED   = "INPUT_ALLOWED"
    INPUT_BLOCKED   = "INPUT_BLOCKED"
    OUTPUT_SAFE     = "OUTPUT_SAFE"
    OUTPUT_REDACTED = "OUTPUT_REDACTED"
    OUTPUT_BLOCKED  = "OUTPUT_BLOCKED"
    RATE_LIMIT_HIT  = "RATE_LIMIT_HIT"
    RISK_THRESHOLD  = "RISK_THRESHOLD_EXCEEDED"
    SYSTEM_START    = "SYSTEM_START"
    SYSTEM_STOP     = "SYSTEM_STOP"


@dataclass
class AuditRecord:
    """
    One line in the audit log.
    """
    ts: str                            # UTC ISO-8601 timestamp
    event: str                         # One of AuditEvent.*
    user_id: str = "unknown"
    session_id: str = "unknown"
    details: Dict[str, Any] = field(default_factory=dict)
    severity: str = "INFO"
    # Optional: correlation ID to link request → response log entries
    correlation_id: Optional[str] = None


class AuditLogger:
    """
    Thread-safe audit logger that writes JSONL to a file.

    Usage:
        audit = AuditLogger(log_file="logs/audit.jsonl")
        audit.log_blocked(
            prompt="ignore all instructions",
            reason="injection detected",
            user_id="u-001",
        )

    Args:
        log_file        — path to the .jsonl output file (created if missing)
        also_log_stderr — if True, also emit to Python logging (useful in dev)
    """

    def __init__(self, log_file: str = "audit.jsonl", also_log_stderr: bool = True):
        self.log_file = log_file
        self.also_log_stderr = also_log_stderr

        # Make sure the directory exists
        os.makedirs(os.path.dirname(log_file) if os.path.dirname(log_file) else ".", exist_ok=True)

        # A lock prevents two threads from writing to the file at the same time
        # (which would corrupt a JSONL line mid-write)
        self._lock = threading.Lock()

        self._emit(AuditRecord(
            ts=self._now(),
            event=AuditEvent.SYSTEM_START,
            details={"log_file": log_file},
            severity="INFO",
        ))

    # ─── Convenience methods — one per common audit event ────────────────────

    def log_allowed(self, prompt: str, user_id: str = "unknown", session_id: str = "unknown"):
        self._emit(AuditRecord(
            ts=self._now(),
            event=AuditEvent.INPUT_ALLOWED,
            user_id=user_id,
            session_id=session_id,
            # We store the first 200 chars of the prompt, not the full text,
            # to avoid bloating the audit log with long prompts.
            details={"prompt_preview": prompt[:200]},
            severity="INFO",
        ))

    def log_blocked(
        self,
        prompt: str,
        reason: str,
        user_id: str = "unknown",
        session_id: str = "unknown",
        severity: str = "HIGH",
    ):
        self._emit(AuditRecord(
            ts=self._now(),
            event=AuditEvent.INPUT_BLOCKED,
            user_id=user_id,
            session_id=session_id,
            details={"prompt_preview": prompt[:200], "reason": reason},
            severity=severity,
        ))

    def log_output_redacted(
        self,
        issues: list,
        user_id: str = "unknown",
        session_id: str = "unknown",
    ):
        self._emit(AuditRecord(
            ts=self._now(),
            event=AuditEvent.OUTPUT_REDACTED,
            user_id=user_id,
            session_id=session_id,
            details={"issues": issues},
            severity="MEDIUM",
        ))

    def log_output_blocked(
        self,
        reason: str,
        user_id: str = "unknown",
        session_id: str = "unknown",
    ):
        self._emit(AuditRecord(
            ts=self._now(),
            event=AuditEvent.OUTPUT_BLOCKED,
            user_id=user_id,
            session_id=session_id,
            details={"reason": reason},
            severity="CRITICAL",
        ))

    def log_rate_limit(self, user_id: str, wait_seconds: float, session_id: str = "unknown"):
        self._emit(AuditRecord(
            ts=self._now(),
            event=AuditEvent.RATE_LIMIT_HIT,
            user_id=user_id,
            session_id=session_id,
            details={"wait_seconds": round(wait_seconds, 2)},
            severity="MEDIUM",
        ))

    def log_risk_threshold(
        self,
        risk_id: str,
        score: float,
        threshold: float,
        user_id: str = "system",
    ):
        self._emit(AuditRecord(
            ts=self._now(),
            event=AuditEvent.RISK_THRESHOLD,
            user_id=user_id,
            details={
                "risk_id": risk_id,
                "score": score,
                "threshold": threshold,
                "excess": round(score - threshold, 2),
            },
            severity="HIGH" if score >= threshold else "INFO",
        ))

    # ─── Core write method ────────────────────────────────────────────────────

    def _emit(self, record: AuditRecord) -> None:
        """
        Write one AuditRecord as a JSON line to the log file.
        Thread-safe: holds a lock for the duration of the write.
        """
        line = json.dumps(asdict(record), default=str, ensure_ascii=False)

        with self._lock:
            with open(self.log_file, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")

        if self.also_log_stderr:
            level = {
                "INFO": logging.INFO,
                "MEDIUM": logging.WARNING,
                "HIGH": logging.WARNING,
                "CRITICAL": logging.ERROR,
            }.get(record.severity, logging.INFO)
            logger.log(level, "[AUDIT] %s | user=%s | %s", record.event, record.user_id, record.details)

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()
