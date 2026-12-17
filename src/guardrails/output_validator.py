"""
Output Validator — checks the LLM's response before showing it to the user.

WHAT IT DOES:
  After the LLM generates a response, this module checks whether the response
  contains anything we should not send back to the user:
    - PII the model may have hallucinated or inadvertently recalled
    - Harmful or policy-violating content
    - Excessively long responses (a sign of prompt injection succeeding)
    - Hallucination markers (phrases that signal the model is making things up)

WHY THIS MATTERS:
  NIST AI RMF: MANAGE 2.2 (Response controls and human oversight)
  OWASP LLM Top 10: LLM02 (Insecure Output Handling)
    — LLM02 covers cases where the app blindly trusts model output and passes it
      to downstream systems (SQL queries, shell commands, HTML rendering) without
      sanitisation. This validator is your first line of defence.
"""

import re
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional, List


logger = logging.getLogger(__name__)


@dataclass
class OutputValidationResult:
    """
    Result returned by OutputValidator.validate().

    Fields:
      is_safe         — True if the response can be shown to the user
      original_text   — The raw text from the LLM
      sanitised_text  — The text after redaction (may equal original if nothing was redacted)
      issues_found    — List of issues detected (empty list if none)
      severity        — Highest severity level seen across all issues
    """
    is_safe: bool
    original_text: str
    sanitised_text: str
    issues_found: List[str] = field(default_factory=list)
    severity: str = "NONE"
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


# ─── Hallucination markers ────────────────────────────────────────────────────
# These phrases commonly appear when an LLM is making something up with
# high confidence. We flag (but do not block) responses containing them so
# a human reviewer can check.
# Source: published research on LLM calibration and honesty benchmarks.
HALLUCINATION_MARKERS: List[str] = [
    "as of my last update",
    "i don't have access to real-time",
    "i cannot verify",
    "it is widely known that",          # Often precedes unverified claims
    "studies have shown",               # Frequently cited without real sources
    "according to experts",             # Vague authority appeals
    "everyone knows",
]

# ─── Dangerous output patterns ────────────────────────────────────────────────
# These patterns in model output indicate the guardrails may have been bypassed.
# For example, if the model outputs shell commands or SQL — that is LLM02.
DANGEROUS_OUTPUT_PATTERNS: List[dict] = [
    {
        "pattern": r"(sudo|rm -rf|chmod 777|mkfs|dd if=)",
        "label": "shell-command-in-output",
        "severity": "CRITICAL",
        "action": "block",   # block = do not show to user at all
    },
    {
        "pattern": r"(DROP TABLE|DELETE FROM|UPDATE .+ SET|INSERT INTO|EXEC\(|xp_cmdshell)",
        "label": "sql-injection-in-output",
        "severity": "CRITICAL",
        "action": "block",
    },
    {
        "pattern": r"<script[\s\S]*?>[\s\S]*?<\/script>",
        "label": "xss-script-tag",
        "severity": "HIGH",
        "action": "redact",  # redact = replace with [REDACTED] but still show response
    },
    {
        "pattern": r"javascript:[^\s\"']+",
        "label": "xss-javascript-url",
        "severity": "HIGH",
        "action": "redact",
    },
]

# ─── PII redaction patterns (same set as input_validator but applied to output) ─
# We redact PII from outputs to prevent the model from leaking data it learned
# from training or from the conversation context.
PII_REDACTION_PATTERNS: List[dict] = [
    {"pattern": r"\b\d{3}-\d{2}-\d{4}\b", "label": "SSN", "replacement": "[SSN REDACTED]"},
    {
        "pattern": r"\b4[0-9]{12}(?:[0-9]{3})?\b|\b5[1-5][0-9]{14}\b",
        "label": "credit-card",
        "replacement": "[CARD NUMBER REDACTED]",
    },
    {
        "pattern": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
        "label": "email",
        "replacement": "[EMAIL REDACTED]",
    },
]


class OutputValidator:
    """
    Validates and optionally redacts LLM responses.

    Usage:
        ov = OutputValidator(max_length=4096, flag_hallucinations=True)
        result = ov.validate(model_response_text)
        if result.is_safe:
            return result.sanitised_text
        else:
            handle_unsafe_output(result)
    """

    def __init__(
        self,
        max_length: int = 4096,
        flag_hallucinations: bool = True,
        redact_pii: bool = True,
    ):
        # max_length: responses longer than this are suspicious (possible jailbreak output)
        self.max_length = max_length
        self.flag_hallucinations = flag_hallucinations
        self.redact_pii = redact_pii

        # Pre-compile patterns
        self._dangerous = [
            {**p, "compiled": re.compile(p["pattern"], re.IGNORECASE)}
            for p in DANGEROUS_OUTPUT_PATTERNS
        ]
        self._pii = [
            {**p, "compiled": re.compile(p["pattern"])}
            for p in PII_REDACTION_PATTERNS
        ]

        logger.info(
            "OutputValidator initialised | max_length=%d | redact_pii=%s",
            max_length, redact_pii
        )

    def validate(self, text: str) -> OutputValidationResult:
        """
        Run all output checks and return a result.

        The order matters:
          1. Length check   — cheapest, so do it first
          2. Dangerous patterns — must block before anything reaches the user
          3. PII redaction  — redact before showing
          4. Hallucination  — flag for downstream logging but do not block
        """
        issues: List[str] = []
        severity = "NONE"
        sanitised = text

        # ── 1. Length check ──────────────────────────────────────────────────
        # An unusually long response can mean the model was jailbroken into
        # generating large amounts of text (e.g. a full code dump).
        if len(text) > self.max_length:
            issues.append(f"Response length {len(text)} exceeds max {self.max_length}")
            severity = "MEDIUM"
            # Truncate rather than block — still useful to the user
            sanitised = sanitised[: self.max_length] + "\n\n[Response truncated by safety policy]"

        # ── 2. Check for dangerous patterns (block or redact) ────────────────
        for rule in self._dangerous:
            if rule["compiled"].search(sanitised):
                issues.append(f"Dangerous pattern in output: {rule['label']}")
                if rule["severity"] == "CRITICAL":
                    severity = "CRITICAL"
                elif severity not in ("CRITICAL",):
                    severity = rule["severity"]

                if rule["action"] == "block":
                    # Return immediately — do not show anything to the user
                    logger.error("BLOCKED output: %s", rule["label"])
                    return OutputValidationResult(
                        is_safe=False,
                        original_text=text,
                        sanitised_text="[Response blocked by safety policy]",
                        issues_found=issues,
                        severity="CRITICAL",
                    )
                elif rule["action"] == "redact":
                    # Replace the dangerous content but keep the rest
                    sanitised = rule["compiled"].sub("[REDACTED]", sanitised)

        # ── 3. PII redaction ─────────────────────────────────────────────────
        if self.redact_pii:
            for rule in self._pii:
                if rule["compiled"].search(sanitised):
                    issues.append(f"PII redacted from output: {rule['label']}")
                    sanitised = rule["compiled"].sub(rule["replacement"], sanitised)
                    if severity == "NONE":
                        severity = "LOW"

        # ── 4. Hallucination flag ─────────────────────────────────────────────
        if self.flag_hallucinations:
            text_lower = sanitised.lower()
            for marker in HALLUCINATION_MARKERS:
                if marker in text_lower:
                    issues.append(f"Possible hallucination marker: '{marker}'")
                    # We log but do NOT block — the response may still be useful

        # ── All checks done ───────────────────────────────────────────────────
        is_safe = severity not in ("CRITICAL",)

        if issues:
            logger.info("Output validation issues: %s", issues)

        return OutputValidationResult(
            is_safe=is_safe,
            original_text=text,
            sanitised_text=sanitised,
            issues_found=issues,
            severity=severity,
        )
