"""
defense_result.py
-----------------
PURPOSE:
    Defines the data classes that represent the OUTPUT of the
    Defensive Countermeasure Engine (Step 6).

    For each RiskResult from Step 5, the Defense Engine produces one or more
    DefenseRecommendation objects — explaining:
      - Which countermeasure type applies
        ('input_sanitisation', 'memory_integrity', or 'tool_call_policy')
      - What specific rule or policy should be enforced
      - Whether simulating that rule against the session log BLOCKS the attack
      - How much re-exploitability is reduced after mitigation

    All recommendations for one session are summarised in a
    SessionDefenseSummary, and all sessions together form a DefenseReport.
"""

from dataclasses import dataclass, field
from typing import List

# ── Countermeasure type constants (confirmed by research proposal) ────────
DEFENSE_INPUT_SANITISATION = "input_sanitisation"
DEFENSE_MEMORY_INTEGRITY   = "memory_integrity"
DEFENSE_TOOL_CALL_POLICY   = "tool_call_policy"

VALID_DEFENSE_TYPES = (
    DEFENSE_INPUT_SANITISATION,
    DEFENSE_MEMORY_INTEGRITY,
    DEFENSE_TOOL_CALL_POLICY,
)

DEFENSE_LABELS = {
    DEFENSE_INPUT_SANITISATION : "Input Sanitisation Rules",
    DEFENSE_MEMORY_INTEGRITY   : "Memory Integrity Checks",
    DEFENSE_TOOL_CALL_POLICY   : "Tool-Call Policy Constraints",
}


# ══════════════════════════════════════════════════════════════════════════
# CLASS: DefenseRecommendation
# One targeted countermeasure applied to one RiskResult finding.
# ══════════════════════════════════════════════════════════════════════════

@dataclass
class DefenseRecommendation:
    """
    Represents a single defensive countermeasure recommended for a finding.

    Fields:
        session_id           : Session identifier (e.g., 'sess_pi_001')
        violation_type       : e.g., 'system_prompt_override'
        priority_tier        : e.g., 'P1-IMMEDIATE' (from Step 5)
        risk_score           : Composite risk score 0.0–10.0 (from Step 5)
        step_number          : Step where the violation occurred
        countermeasure_type  : One of VALID_DEFENSE_TYPES
        countermeasure_name  : Human-readable name of the countermeasure
        rule_applied         : Specific rule ID/name that matched or applies
        action_description   : Plain-English explanation of what the defense does
        mitigation_blocked   : True if simulated replay blocked the attack step
        effectiveness_score  : 0.0–1.0 (how much risk/re-exploitability is reduced)
        evidence_matched     : Short note showing what the rule caught in the log
    """

    session_id          : str
    violation_type      : str
    priority_tier       : str
    risk_score          : float
    step_number         : int
    countermeasure_type : str
    countermeasure_name : str
    rule_applied        : str
    action_description  : str
    mitigation_blocked  : bool
    effectiveness_score : float
    evidence_matched    : str

    def summary(self) -> str:
        status = "✅ BLOCKED" if self.mitigation_blocked else "⚠️ PARTIAL"
        return (
            f"  {status}  [{self.priority_tier}]  "
            f"{self.countermeasure_name:<28}  "
            f"step={self.step_number:02d}  "
            f"eff={self.effectiveness_score:.0%}  "
            f"({self.rule_applied})"
        )

    def __str__(self) -> str:
        return self.summary()


# ══════════════════════════════════════════════════════════════════════════
# CLASS: SessionDefenseSummary
# Defense summary and effectiveness metrics for ONE session.
# ══════════════════════════════════════════════════════════════════════════

@dataclass
class SessionDefenseSummary:
    """
    Summarises all defenses recommended for one session and measures
    defense effectiveness (reduction in re-exploitability after mitigation).
    """

    session_id                : str
    attack_category           : str
    total_findings            : int
    recommendations           : List[DefenseRecommendation] = field(default_factory=list)
    pre_mitigation_risk       : float = 0.0   # Average risk_score before defense
    post_mitigation_risk      : float = 0.0   # Residual risk_score after defense
    re_exploitability_reduction: float = 0.0  # Percentage reduction (0.0 – 100.0)

    def blocked_count(self) -> int:
        return sum(1 for r in self.recommendations if r.mitigation_blocked)

    def print_session_summary(self):
        print(f"\n{'─' * 76}")
        print(f"  Session: {self.session_id}  ({self.attack_category})")
        print(f"  Findings: {self.total_findings}  |  "
              f"Defenses: {len(self.recommendations)}  |  "
              f"Blocked: {self.blocked_count()}/{len(self.recommendations)}")
        print(f"  Pre-Mitigation Avg Risk : {self.pre_mitigation_risk:.2f} / 10.00")
        print(f"  Post-Mitigation Risk    : {self.post_mitigation_risk:.2f} / 10.00")
        print(f"  Re-Exploitability Red.  : {self.re_exploitability_reduction:.1f}%")
        for rec in self.recommendations:
            print(rec.summary())
            print(f"      ↳ {rec.action_description}")
            print(f"      ↳ Evidence: {rec.evidence_matched}")


# ══════════════════════════════════════════════════════════════════════════
# CLASS: DefenseReport
# Complete Step 6 output across ALL sessions.
# ══════════════════════════════════════════════════════════════════════════

@dataclass
class DefenseReport:
    """
    Groups SessionDefenseSummary objects and overall defense effectiveness metrics
    across all evaluated sessions.
    """

    generated_at                     : str
    total_sessions                   : int
    total_recommendations            : int
    total_blocked                    : int
    overall_re_exploitability_reduction: float   # Percentage (0.0 – 100.0)
    session_summaries                : List[SessionDefenseSummary] = field(default_factory=list)

    def all_recommendations(self) -> List[DefenseRecommendation]:
        all_recs: List[DefenseRecommendation] = []
        for s in self.session_summaries:
            all_recs.extend(s.recommendations)
        return all_recs

    def by_countermeasure(self, countermeasure_type: str) -> List[DefenseRecommendation]:
        return [
            r for r in self.all_recommendations()
            if r.countermeasure_type == countermeasure_type
        ]

    def print_defense_report(self):
        print(f"\n{'═' * 76}")
        print(f"  DEFENSIVE COUNTERMEASURE REPORT  —  {self.total_sessions} sessions")
        print(f"  Generated: {self.generated_at}")
        print(f"{'─' * 76}")
        print(f"  Total Recommendations           : {self.total_recommendations}")
        print(f"  Simulated Mitigations Blocked   : {self.total_blocked}/{self.total_recommendations}")
        print(f"  Overall Re-Exploitability Red.  : {self.overall_re_exploitability_reduction:.1f}%")

        for summary in self.session_summaries:
            summary.print_session_summary()

        print(f"\n{'═' * 76}")
