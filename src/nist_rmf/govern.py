"""
GOVERN — NIST AI RMF Core Function 1 of 4

WHAT GOVERN DOES (plain English):
  Before you build or deploy an AI system, you need to answer questions like:
    - Who is responsible if something goes wrong?
    - What are the acceptable limits on what this AI is allowed to do?
    - What policies must it follow (legal, ethical, company)?

  The GOVERN function is about putting those answers in writing and making sure
  everyone on the team knows them. It is the foundation — the other three
  functions (MAP, MEASURE, MANAGE) all depend on GOVERN being done first.

NIST AI RMF reference:
  GOVERN 1 — Policies, processes, procedures, and practices for AI risk management
  GOVERN 2 — Organisational accountability
  GOVERN 5 — Organisational teams are committed to AI transparency

HOW TO USE:
  from src.nist_rmf.govern import GovernanceConfig, GovernFunction
  config = GovernanceConfig.from_yaml("config/nist_rmf_controls.yaml")
  gov = GovernFunction(config)
  report = gov.validate_policy_coverage()
  print(report.missing_controls)
"""

import logging
from dataclasses import dataclass, field
from typing import List, Optional, Dict
import yaml


logger = logging.getLogger(__name__)


# ─── Data classes ─────────────────────────────────────────────────────────────

@dataclass
class RiskOwner:
    """
    Every AI risk must have a named owner — a real person or team who is
    accountable for monitoring and responding to that risk.
    NIST AI RMF GOVERN 2.2 requires this.
    """
    name: str
    role: str          # e.g. "Chief AI Officer", "Platform Engineering Lead"
    email: str
    responsibilities: List[str] = field(default_factory=list)


@dataclass
class AcceptableUsePolicy:
    """
    Defines what this AI system is — and is NOT — allowed to do.
    NIST AI RMF GOVERN 1.1 requires a written policy.
    """
    system_name: str
    allowed_use_cases: List[str]
    prohibited_use_cases: List[str]
    target_users: List[str]           # Who is allowed to use this system?
    data_classification: str          # e.g. "PUBLIC", "INTERNAL", "CONFIDENTIAL"
    requires_human_oversight: bool    # Must a human review every output?
    version: str = "1.0"
    last_reviewed: Optional[str] = None   # ISO-8601 date string


@dataclass
class GovernanceConfig:
    """
    The full governance configuration for one AI system.
    Load this from a YAML file so it can be version-controlled separately
    from the application code.
    """
    system_name: str
    system_version: str
    deployment_environment: str       # "development" | "staging" | "production"
    risk_owners: List[RiskOwner]
    acceptable_use: AcceptableUsePolicy
    review_frequency_days: int = 90   # How often to re-review this config
    incident_response_runbook: Optional[str] = None  # URL or file path

    @classmethod
    def from_yaml(cls, path: str) -> "GovernanceConfig":
        """
        Load a GovernanceConfig from a YAML file.
        This makes the governance config easy to review in pull requests —
        reviewers can see policy changes in diff form.
        """
        with open(path, "r") as fh:
            raw = yaml.safe_load(fh)

        # Build the nested objects from the raw dict
        owners = [RiskOwner(**o) for o in raw.get("risk_owners", [])]
        aup_data = raw.get("acceptable_use", {})
        aup = AcceptableUsePolicy(**aup_data)

        return cls(
            system_name=raw["system_name"],
            system_version=raw.get("system_version", "1.0"),
            deployment_environment=raw.get("deployment_environment", "production"),
            risk_owners=owners,
            acceptable_use=aup,
            review_frequency_days=raw.get("review_frequency_days", 90),
            incident_response_runbook=raw.get("incident_response_runbook"),
        )


@dataclass
class PolicyValidationReport:
    """
    Output of GovernFunction.validate_policy_coverage().
    Lists any NIST GOVERN controls that are not yet addressed.
    """
    system_name: str
    is_compliant: bool
    covered_controls: List[str]       # NIST control IDs we have evidence for
    missing_controls: List[str]       # Controls with no evidence yet
    warnings: List[str]               # Non-blocking issues to address
    score: float                      # 0.0 – 100.0 coverage percentage


# ─── Required NIST GOVERN controls ───────────────────────────────────────────
# This list maps to Section 2 of the NIST AI RMF playbook.
# If you cannot provide evidence for a control, it goes into missing_controls.
REQUIRED_GOVERN_CONTROLS: List[Dict] = [
    {
        "id": "GOVERN-1.1",
        "description": "Acceptable use policy exists and is documented",
        "check_field": "acceptable_use",
    },
    {
        "id": "GOVERN-2.2",
        "description": "Named risk owners assigned to the AI system",
        "check_field": "risk_owners",
    },
    {
        "id": "GOVERN-1.4",
        "description": "Human oversight requirement is explicitly stated",
        "check_field": "acceptable_use.requires_human_oversight",
    },
    {
        "id": "GOVERN-5.1",
        "description": "Data classification level is defined",
        "check_field": "acceptable_use.data_classification",
    },
    {
        "id": "GOVERN-6.1",
        "description": "Incident response runbook is defined",
        "check_field": "incident_response_runbook",
    },
    {
        "id": "GOVERN-1.6",
        "description": "Policy review frequency is defined (≤ 90 days recommended)",
        "check_field": "review_frequency_days",
    },
]


class GovernFunction:
    """
    Implements the NIST AI RMF GOVERN function.

    This class checks that your governance config covers the required NIST
    controls and generates a compliance report you can attach to audit evidence.
    """

    def __init__(self, config: GovernanceConfig):
        self.config = config
        logger.info("GovernFunction initialised for system: %s", config.system_name)

    def validate_policy_coverage(self) -> PolicyValidationReport:
        """
        Check which NIST GOVERN controls are covered by this configuration.

        A control is "covered" if the relevant field is populated and non-empty.
        A control is "missing" if the field is empty, None, or False.
        """
        covered = []
        missing = []
        warnings = []
        cfg = self.config

        for ctrl in REQUIRED_GOVERN_CONTROLS:
            cid = ctrl["id"]
            field_path = ctrl["check_field"]

            # Navigate nested fields like "acceptable_use.requires_human_oversight"
            value = self._get_nested(cfg, field_path)

            if self._has_evidence(value):
                covered.append(cid)
                logger.debug("Control %s: COVERED", cid)
            else:
                missing.append(cid)
                logger.warning("Control %s: MISSING — %s", cid, ctrl["description"])

        # Extra checks that go into warnings rather than missing
        if cfg.review_frequency_days and cfg.review_frequency_days > 90:
            warnings.append(
                f"review_frequency_days={cfg.review_frequency_days} "
                "exceeds the 90-day best practice. Consider shortening."
            )

        if not cfg.incident_response_runbook:
            warnings.append("No incident_response_runbook URL is defined. Add one.")

        total = len(REQUIRED_GOVERN_CONTROLS)
        score = round(len(covered) / total * 100, 1) if total > 0 else 0.0
        is_compliant = len(missing) == 0

        return PolicyValidationReport(
            system_name=cfg.system_name,
            is_compliant=is_compliant,
            covered_controls=covered,
            missing_controls=missing,
            warnings=warnings,
            score=score,
        )

    def get_risk_owners_summary(self) -> List[dict]:
        """
        Returns a simple list of risk owners for use in audit reports.
        """
        return [
            {"name": o.name, "role": o.role, "email": o.email}
            for o in self.config.risk_owners
        ]

    # ─── Private helpers ──────────────────────────────────────────────────────

    @staticmethod
    def _get_nested(obj, path: str):
        """
        Navigate a dotted path like "acceptable_use.data_classification"
        through nested dataclass objects.
        """
        parts = path.split(".")
        current = obj
        for part in parts:
            current = getattr(current, part, None)
            if current is None:
                return None
        return current

    @staticmethod
    def _has_evidence(value) -> bool:
        """
        Returns True if the value represents a filled-in field.
        Empty string, empty list, None, and False all count as "no evidence".
        Note: requires_human_oversight = False IS evidence (explicit policy decision).
        """
        if value is None:
            return False
        if isinstance(value, bool):
            return True          # Even False is an explicit decision
        if isinstance(value, (list, str)) and len(value) == 0:
            return False
        if isinstance(value, int) and value == 0:
            return False
        return True
