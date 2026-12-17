"""
MEASURE — NIST AI RMF Core Function 3 of 4

WHAT MEASURE DOES (plain English):
  After you have identified your risks with MAP, MEASURE asks:
    "How bad ARE these risks, really?"

  It turns qualitative risk descriptions ("this model might be biased") into
  numbers you can track over time ("bias score = 0.14, threshold = 0.10").
  You can then graph these numbers, set alerts, and demonstrate to auditors
  that your risks are within acceptable bounds.

  Key things MEASURE covers:
    - Risk scoring (likelihood × impact)
    - Bias and fairness evaluation
    - Hallucination rate tracking
    - Security test results (from red-team / adversarial tests)
    - Model performance drift detection

NIST AI RMF reference:
  MEASURE 2.1 — Test and evaluate AI systems
  MEASURE 2.5 — Adversarial testing (red-teaming)
  MEASURE 2.9 — Monitor for performance drift over time
  MEASURE 4.1 — Communicate risk measurements to relevant stakeholders
"""

import logging
import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import List, Dict, Optional


logger = logging.getLogger(__name__)


# ─── Risk scoring constants ───────────────────────────────────────────────────
# NIST recommends a 5×5 risk matrix (likelihood × impact, each 1–5).
# We normalise to 0–100 for easy dashboard display.
# Source: NIST AI RMF Playbook, SP 100-1, Appendix B.

RISK_LEVELS = {
    (0.0,  40.0): "LOW",
    (40.0, 70.0): "MEDIUM",
    (70.0, 90.0): "HIGH",
    (90.0, 101.0): "CRITICAL",
}


def score_to_level(score: float) -> str:
    """Convert a 0–100 risk score to a human-readable level."""
    for (low, high), label in RISK_LEVELS.items():
        if low <= score < high:
            return label
    return "CRITICAL"


# ─── Data classes ─────────────────────────────────────────────────────────────

@dataclass
class RiskScore:
    """
    One risk measurement result.

    Fields:
      risk_id       — unique identifier linking back to a MAP threat entry
      name          — short description of the risk
      likelihood    — probability the risk occurs (0.0 to 1.0)
      impact        — how bad it would be if it did occur (0.0 to 1.0)
      score         — likelihood × impact × 100 (0–100 scale)
      level         — LOW / MEDIUM / HIGH / CRITICAL
      measured_at   — when this was measured
      evidence      — optional note about how likelihood/impact were estimated
    """
    risk_id: str
    name: str
    likelihood: float    # 0.0 (never happens) to 1.0 (always happens)
    impact: float        # 0.0 (no effect) to 1.0 (catastrophic effect)
    score: float = field(init=False)
    level: str = field(init=False)
    measured_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    evidence: str = ""

    def __post_init__(self):
        # score and level are always derived — never set them directly
        self.score = round(self.likelihood * self.impact * 100, 2)
        self.level = score_to_level(self.score)


@dataclass
class BiasMetrics:
    """
    Fairness and bias measurements.
    These map to NIST MEASURE 2.6 (Bias, fairness, and equity).

    Fields:
      demographic_parity_diff — difference in positive prediction rates
                                 between groups (0 = perfectly fair)
      equal_opportunity_diff  — difference in true positive rates between groups
      disparate_impact_ratio  — ratio of positive rates (1.0 = perfectly fair)
    """
    model_name: str
    dataset_name: str
    demographic_parity_diff: float
    equal_opportunity_diff: float
    disparate_impact_ratio: float
    protected_attribute: str           # e.g. "gender", "race", "age"
    evaluation_set_size: int
    measured_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def is_within_threshold(
        self,
        max_parity_diff: float = 0.10,
        min_impact_ratio: float = 0.80,
    ) -> bool:
        """
        Returns True if the bias metrics meet standard fairness thresholds.
        The 0.10 / 0.80 defaults are common in Fair Lending and EEOC contexts.
        """
        return (
            abs(self.demographic_parity_diff) <= max_parity_diff
            and self.disparate_impact_ratio >= min_impact_ratio
        )


@dataclass
class EvaluationSummary:
    """
    A complete snapshot of MEASURE results for one evaluation run.
    Store these in a database or object storage so you can track trends.
    """
    system_name: str
    evaluation_id: str
    risk_scores: List[RiskScore]
    bias_metrics: Optional[BiasMetrics]
    overall_risk_level: str = field(init=False)
    high_risk_count: int = field(init=False)
    critical_risk_count: int = field(init=False)
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def __post_init__(self):
        levels = [r.level for r in self.risk_scores]
        self.critical_risk_count = levels.count("CRITICAL")
        self.high_risk_count = levels.count("HIGH")
        # Overall system level = worst individual risk
        if "CRITICAL" in levels:
            self.overall_risk_level = "CRITICAL"
        elif "HIGH" in levels:
            self.overall_risk_level = "HIGH"
        elif "MEDIUM" in levels:
            self.overall_risk_level = "MEDIUM"
        else:
            self.overall_risk_level = "LOW"

    def to_json(self) -> str:
        """Serialise to JSON for storage or API response."""
        return json.dumps(asdict(self), indent=2, default=str)


class MeasureFunction:
    """
    Implements the NIST AI RMF MEASURE function.

    This class:
      1. Calculates risk scores for a list of identified threats
      2. Evaluates whether bias metrics are within acceptable bounds
      3. Generates an EvaluationSummary you can store and diff over time
    """

    def __init__(self, system_name: str):
        self.system_name = system_name
        logger.info("MeasureFunction initialised for: %s", system_name)

    def calculate_risk_scores(self, threats: List[Dict]) -> List[RiskScore]:
        """
        Convert a list of threat descriptions into scored RiskScore objects.

        Each threat dict should have keys:
          - risk_id    (str)
          - name       (str)
          - likelihood (float 0–1)
          - impact     (float 0–1)
          - evidence   (str, optional)

        Example input:
            threats = [
                {"risk_id": "T-001", "name": "Prompt injection",
                 "likelihood": 0.7, "impact": 0.9},
                {"risk_id": "T-002", "name": "Hallucination",
                 "likelihood": 0.5, "impact": 0.6},
            ]
        """
        scores = []
        for t in threats:
            rs = RiskScore(
                risk_id=t["risk_id"],
                name=t["name"],
                likelihood=t["likelihood"],
                impact=t["impact"],
                evidence=t.get("evidence", ""),
            )
            scores.append(rs)
            logger.info(
                "Risk scored | id=%s | score=%.1f | level=%s",
                rs.risk_id, rs.score, rs.level,
            )
        return scores

    def evaluate_bias(
        self,
        model_name: str,
        dataset_name: str,
        demographic_parity_diff: float,
        equal_opportunity_diff: float,
        disparate_impact_ratio: float,
        protected_attribute: str,
        evaluation_set_size: int,
    ) -> BiasMetrics:
        """
        Record bias measurements and check them against standard thresholds.
        """
        bm = BiasMetrics(
            model_name=model_name,
            dataset_name=dataset_name,
            demographic_parity_diff=demographic_parity_diff,
            equal_opportunity_diff=equal_opportunity_diff,
            disparate_impact_ratio=disparate_impact_ratio,
            protected_attribute=protected_attribute,
            evaluation_set_size=evaluation_set_size,
        )
        if not bm.is_within_threshold():
            logger.warning(
                "BIAS THRESHOLD EXCEEDED | model=%s | attr=%s | "
                "parity_diff=%.3f | impact_ratio=%.3f",
                model_name, protected_attribute,
                demographic_parity_diff, disparate_impact_ratio,
            )
        else:
            logger.info(
                "Bias within threshold | model=%s | attr=%s",
                model_name, protected_attribute
            )
        return bm

    def build_evaluation_summary(
        self,
        evaluation_id: str,
        threats: List[Dict],
        bias_data: Optional[Dict] = None,
    ) -> EvaluationSummary:
        """
        One-shot method: score risks + evaluate bias + build summary.

        Args:
            evaluation_id — a unique ID (e.g. CI run number, timestamp)
            threats       — list of threat dicts (see calculate_risk_scores)
            bias_data     — optional dict of bias metric kwargs
        """
        risk_scores = self.calculate_risk_scores(threats)
        bias_metrics = None
        if bias_data:
            bias_metrics = self.evaluate_bias(**bias_data)

        summary = EvaluationSummary(
            system_name=self.system_name,
            evaluation_id=evaluation_id,
            risk_scores=risk_scores,
            bias_metrics=bias_metrics,
        )
        logger.info(
            "Evaluation complete | id=%s | overall=%s | critical=%d | high=%d",
            evaluation_id, summary.overall_risk_level,
            summary.critical_risk_count, summary.high_risk_count,
        )
        return summary
