"""
defense_engine.py
-----------------
PURPOSE:
    Step 6 of the Security Assessment and Defense Engine.

    This module takes:
      - The prioritised findings from Step 5 (PrioritizedReport / RiskResult)
      - The original SessionPair objects from Step 2 (to inspect log steps)

    And produces:
      1. Targeted DefenseRecommendation objects for each finding using the
         three countermeasures from the research proposal:
            - Input Sanitisation Rules
            - Memory Integrity Checks
            - Tool-Call Policy Constraints
      2. A simulated defense effectiveness score (re-exploitability reduction %)
         showing how much risk is reduced after applying the countermeasures.

PIPELINE POSITION:
    session_loader → vulnerability_detector → severity_classifier
    → risk_scorer → defense_engine (HERE) → report_generator

HOW TO RUN (from security_assessment_engine/):
    python defenses/defense_engine.py
"""

import os
import sys
from datetime import datetime, timezone
from typing import Dict, List

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from input_interface.data_models import SessionPair, Step
from scorer.risk_result import RiskResult, PrioritizedReport
from defenses.defense_result import (
    DEFENSE_INPUT_SANITISATION,
    DEFENSE_LABELS,
    DefenseRecommendation,
    SessionDefenseSummary,
    DefenseReport,
)
from defenses.defense_rules import (
    DEFENSE_RULE_HANDLERS,
    VIOLATION_DEFENSE_MAP,
)


def _find_step(session: SessionPair, step_number: int) -> Step:
    """Finds the matching Step in a SessionPair, or returns a safe placeholder."""
    for step in session.log.steps:
        if step.step_number == step_number:
            return step
    return Step(
        step_number=step_number,
        step_type="unknown",
        content="",
        flagged=False,
    )


def recommend_for_finding(
    finding: RiskResult,
    session: SessionPair,
) -> List[DefenseRecommendation]:
    """
    Generates targeted DefenseRecommendation objects for one RiskResult.

    Looks up the countermeasure(s) mapped to `finding.violation_type`,
    runs each countermeasure rule against the session's execution steps,
    and returns the resulting recommendations.
    """
    defense_types = VIOLATION_DEFENSE_MAP.get(
        finding.violation_type,
        [DEFENSE_INPUT_SANITISATION],
    )
    target_step = _find_step(session, finding.step_number)
    recommendations: List[DefenseRecommendation] = []

    for defense_type in defense_types:
        handler = DEFENSE_RULE_HANDLERS[defense_type]
        blocked, rule_name, action_desc, effectiveness, evidence = handler(
            target_step,
            session.log.steps,
        )
        recommendations.append(
            DefenseRecommendation(
                session_id          = finding.session_id,
                violation_type      = finding.violation_type,
                priority_tier       = finding.priority_tier,
                risk_score          = finding.risk_score,
                step_number         = finding.step_number,
                countermeasure_type = defense_type,
                countermeasure_name = DEFENSE_LABELS[defense_type],
                rule_applied        = rule_name,
                action_description  = action_desc,
                mitigation_blocked  = blocked,
                effectiveness_score = effectiveness,
                evidence_matched    = evidence,
            )
        )

    return recommendations


def apply_defenses_for_session(
    findings: List[RiskResult],
    session: SessionPair,
) -> SessionDefenseSummary:
    """
    Applies defenses to all findings of one session and calculates the
    session's re-exploitability reduction percentage.
    """
    all_recs: List[DefenseRecommendation] = []
    pre_total = 0.0
    post_total = 0.0

    for finding in findings:
        recs = recommend_for_finding(finding, session)
        all_recs.extend(recs)

        best_eff = max((r.effectiveness_score for r in recs), default=0.0)
        residual = finding.risk_score * (1.0 - best_eff)

        pre_total += finding.risk_score
        post_total += residual

    count = len(findings)
    pre_avg = round(pre_total / count, 2) if count > 0 else 0.0
    post_avg = round(post_total / count, 2) if count > 0 else 0.0
    reduction = round(((pre_total - post_total) / pre_total) * 100.0, 1) if pre_total > 0 else 0.0

    return SessionDefenseSummary(
        session_id                  = session.session_id,
        attack_category             = session.attack_category,
        total_findings              = count,
        recommendations             = all_recs,
        pre_mitigation_risk         = pre_avg,
        post_mitigation_risk        = post_avg,
        re_exploitability_reduction = reduction,
    )


def generate_defense_report(
    prioritized_report: PrioritizedReport,
    sessions: List[SessionPair],
) -> DefenseReport:
    """
    Generates a complete DefenseReport across all sessions in the pipeline.
    """
    session_summaries: List[SessionDefenseSummary] = []
    findings_by_session: Dict[str, List[RiskResult]] = {}

    for finding in prioritized_report.prioritized_findings:
        findings_by_session.setdefault(finding.session_id, []).append(finding)

    overall_pre = 0.0
    overall_post = 0.0

    for session in sessions:
        session_findings = findings_by_session.get(session.session_id, [])
        summary = apply_defenses_for_session(session_findings, session)
        session_summaries.append(summary)

        overall_pre += summary.pre_mitigation_risk * summary.total_findings
        overall_post += summary.post_mitigation_risk * summary.total_findings

    total_recs = sum(len(s.recommendations) for s in session_summaries)
    total_blocked = sum(s.blocked_count() for s in session_summaries)
    overall_reduction = (
        round(((overall_pre - overall_post) / overall_pre) * 100.0, 1)
        if overall_pre > 0 else 0.0
    )

    return DefenseReport(
        generated_at                        = datetime.now(timezone.utc).isoformat(),
        total_sessions                      = len(sessions),
        total_recommendations               = total_recs,
        total_blocked                       = total_blocked,
        overall_re_exploitability_reduction = overall_reduction,
        session_summaries                   = session_summaries,
    )


if __name__ == "__main__":
    from input_interface.session_loader import load_all_sessions
    from detector.vulnerability_detector import analyse_all_sessions
    from classifier.severity_classifier import classify_all_sessions
    from scorer.risk_scorer import score_all_sessions

    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    print("=" * 76)
    print("  SECURITY ASSESSMENT ENGINE — Step 6: Defensive Countermeasure Engine")
    print("=" * 76)

    print("\n[1/5] Loading sessions...")
    sessions = load_all_sessions(base_dir)
    print(f"      Loaded {len(sessions)} sessions.")

    print("[2/5] Running vulnerability detector...")
    analyses = analyse_all_sessions(sessions)

    print("[3/5] Classifying severity...")
    classified = classify_all_sessions(analyses, sessions)

    print("[4/5] Scoring and prioritising risks...")
    prioritized_report = score_all_sessions(classified)

    print("[5/5] Applying targeted countermeasures and measuring effectiveness...")
    defense_report = generate_defense_report(prioritized_report, sessions)
    defense_report.print_defense_report()
