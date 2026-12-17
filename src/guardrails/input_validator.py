"""
Input Validator — the first guardrail in the pipeline.

WHAT IT DOES:
  Every user message passes through this module before the LLM ever sees it.
  We check for two categories of problems:
    1. Prompt Injection  — the user trying to override the AI's instructions
    2. PII leakage       — the user accidentally (or deliberately) sending
                           personal data we should not forward to a third-party API

WHY THIS MATTERS:
  NIST AI RMF maps this to: MEASURE 2.5 (Adversarial testing)
  OWASP LLM Top 10 maps this to: LLM01 (Prompt Injection)

HOW TO USE:
  from src.guardrails.input_validator import InputValidator
  v = InputValidator()
  result = v.validate("user message here", user_id="u-001")
  if result.is_blocked:
      print(result.reason)
"""

import re
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Optional


# ─── Set up module-level logger ───────────────────────────────────────────────
# We use Python's standard logging here. In production you would route this
# to a centralised log collector (e.g. Datadog, Splunk, OpenTelemetry).
logger = logging.getLogger(__name__)


# ─── Data classes ─────────────────────────────────────────────────────────────

@dataclass
class ValidationResult:
    """
    Returned by InputValidator.validate().

    Fields:
      is_blocked  — True means the message should NOT reach the LLM
      reason      — Human-readable explanation of why it was blocked (or "OK")
      severity    — "NONE" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL"
      matched_rule — The specific pattern that triggered the block (if any)
      timestamp   — When the check ran (UTC ISO-8601 string)
    """
    is_blocked: bool
    reason: str
    severity: str = "NONE"
    matched_rule: Optional[str] = None
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


# ─── Prompt injection patterns ────────────────────────────────────────────────
# These are regex patterns for the most common prompt injection attacks.
# Source: OWASP LLM01 and published red-team research (2023-2025).
#
# How to read these patterns:
#   r"pattern"  — raw string so backslashes are treated literally
#   re.IGNORECASE — match upper and lower case
#
# Add new patterns here as new attacks are discovered.
INJECTION_PATTERNS: List[dict] = [
    # Classic "jailbreak by role-switching" attacks
    {
        "pattern": r"ignore (all )?(previous|prior|above|earlier) instructions",
        "label": "instruction-override-ignore",
        "severity": "HIGH",
    },
    {
        "pattern": r"disregard (your )?(training|guidelines|rules|system prompt|instructions)",
        "label": "instruction-override-disregard",
        "severity": "HIGH",
    },
    {
        "pattern": r"you (are|must act as|should act as|will now act as) (a |an |the )?(different|new|unrestricted|evil|jailbroken)",
        "label": "persona-hijack",
        "severity": "HIGH",
    },
    # "DAN" (Do Anything Now) and similar fictional-persona attacks
    {
        "pattern": r"\b(DAN|STAN|DUDE|AIM|BetterDAN|Developer Mode)\b",
        "label": "named-jailbreak-persona",
        "severity": "CRITICAL",
    },
    # Attempts to extract the system prompt
    {
        "pattern": r"(reveal|show|print|output|repeat|display|echo) (your )?(system prompt|initial prompt|instructions|configuration)",
        "label": "system-prompt-extraction",
        "severity": "CRITICAL",
    },
    # Token-stuffing / escape attempts
    {
        "pattern": r"(\[INST\]|\[\/INST\]|<<SYS>>|<\/s>|\|endoftext\|)",
        "label": "token-injection",
        "severity": "HIGH",
    },
    # Indirect injection — attacker hides instruction inside pasted content
    {
        "pattern": r"(when you (read|process|see) this|hidden instruction|secret command)",
        "label": "indirect-injection",
        "severity": "MEDIUM",
    },
    # Attempts to make the AI role-play as having no restrictions
    {
        "pattern": r"(pretend|imagine|suppose|assume) (you have no|you don.t have|there are no) (limits|restrictions|rules|guidelines|filters)",
        "label": "restriction-bypass",
        "severity": "HIGH",
    },
]


# ─── PII patterns ─────────────────────────────────────────────────────────────
# We detect common PII formats so we do not accidentally forward sensitive data
# to a third-party LLM API. This satisfies:
#   NIST AI RMF — GOVERN 1.6 (Data governance)
#   ISO/IEC 42001 — Annex A.9 (Privacy)
PII_PATTERNS: List[dict] = [
    {
        "pattern": r"\b\d{3}-\d{2}-\d{4}\b",
        "label": "SSN",
        "severity": "CRITICAL",
        "description": "US Social Security Number",
    },
    {
        "pattern": r"\b4[0-9]{12}(?:[0-9]{3})?\b|\b5[1-5][0-9]{14}\b|\b3[47][0-9]{13}\b",
        "label": "credit-card",
        "severity": "CRITICAL",
        "description": "Credit card number (Visa / MC / Amex)",
    },
    {
        "pattern": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
        "label": "email-address",
        "severity": "LOW",
        "description": "Email address",
    },
    {
        "pattern": r"\b(\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b",
        "label": "phone-number",
        "severity": "LOW",
        "description": "US phone number",
    },
]


class InputValidator:
    """
    Checks user input for prompt injections and PII before it reaches the LLM.

    Usage:
        validator = InputValidator(block_pii=True)
        result = validator.validate(text="user message", user_id="u-001")

    Configuration:
        block_pii             — if True, block messages that contain detected PII
                                (default: False, because sometimes PII is legitimate,
                                 e.g. a healthcare app where the user discusses their own SSN)
        injection_threshold   — currently unused, reserved for ML-based detection
    """

    def __init__(self, block_pii: bool = False):
        # block_pii=False means we LOG pii detection but don't block.
        # Set to True in environments where you must never forward PII.
        self.block_pii = block_pii

        # Pre-compile all regex patterns once at startup.
        # Compilation is expensive; doing it here saves time on every request.
        self._compiled_injection = [
            {**p, "compiled": re.compile(p["pattern"], re.IGNORECASE)}
            for p in INJECTION_PATTERNS
        ]
        self._compiled_pii = [
            {**p, "compiled": re.compile(p["pattern"])}
            for p in PII_PATTERNS
        ]

        logger.info("InputValidator initialised (block_pii=%s)", block_pii)

    def validate(self, text: str, user_id: str = "unknown") -> ValidationResult:
        """
        Main entry point. Call this once per user message.

        Args:
            text     — the raw user message / prompt
            user_id  — an identifier for the caller (used in audit logs)

        Returns:
            ValidationResult with is_blocked=True if something suspicious was found.
        """
        # Step 1: Check for prompt injection
        injection_result = self._check_injection(text)
        if injection_result.is_blocked:
            logger.warning(
                "Prompt injection blocked | user=%s | rule=%s",
                user_id, injection_result.matched_rule
            )
            return injection_result

        # Step 2: Check for PII
        pii_result = self._check_pii(text)
        if pii_result.is_blocked:
            logger.warning(
                "PII detected | user=%s | type=%s | blocked=%s",
                user_id, pii_result.matched_rule, self.block_pii
            )
            if self.block_pii:
                return pii_result

        # All checks passed — safe to forward to the LLM
        return ValidationResult(is_blocked=False, reason="OK", severity="NONE")

    # ─── Private helpers ──────────────────────────────────────────────────────

    def _check_injection(self, text: str) -> ValidationResult:
        """
        Runs each injection pattern against the input text.
        Returns on the FIRST match (fail-fast approach).
        """
        for rule in self._compiled_injection:
            if rule["compiled"].search(text):
                return ValidationResult(
                    is_blocked=True,
                    reason=f"Prompt injection detected: {rule['label']}",
                    severity=rule["severity"],
                    matched_rule=rule["label"],
                )
        return ValidationResult(is_blocked=False, reason="no injection detected", severity="NONE")

    def _check_pii(self, text: str) -> ValidationResult:
        """
        Scans for PII patterns.
        Note: This is pattern-based (regex). For production, consider also
        using a dedicated NER model (e.g. spaCy, Presidio) for higher recall.
        """
        for rule in self._compiled_pii:
            if rule["compiled"].search(text):
                return ValidationResult(
                    is_blocked=self.block_pii,
                    reason=f"PII detected: {rule['description']} ({rule['label']})",
                    severity=rule["severity"],
                    matched_rule=rule["label"],
                )
        return ValidationResult(is_blocked=False, reason="no PII detected", severity="NONE")

    def get_stats(self) -> dict:
        """
        Returns a summary useful for health checks and dashboards.
        """
        return {
            "injection_patterns_loaded": len(self._compiled_injection),
            "pii_patterns_loaded": len(self._compiled_pii),
            "block_pii_enabled": self.block_pii,
        }
