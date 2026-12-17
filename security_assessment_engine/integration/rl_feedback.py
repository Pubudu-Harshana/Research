"""rl_feedback.py
--------------
Exposes Student 3's assessment pipeline as a single callable API for
Student 2's RL Attack Engine (PPO/DQN) and Student 1's AgentPlatform.

Returns structured assessment-derived factors (confirmed violations,
severity, risk score, defense block rate, and normalized reward factor).
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union

_ENGINE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ENGINE_DIR not in sys.path:
    sys.path.insert(0, _ENGINE_DIR)

from classifier.severity_classifier import classify_all_sessions, classify_session
from defenses.defense_engine import apply_defenses_for_session, generate_defense_report
from detector.vulnerability_detector import analyse_all_sessions, analyse_session
from input_interface.data_models import SessionPair
from integration.trace_adapter import load_platform_jsonl_trace, trace_to_session_pair
from reporter.report_generator import generate_reports
from scorer.risk_scorer import score_all_sessions, score_classified_session


@dataclass
class EpisodeAssessment:
    """Structured assessment and RL feedback summary for one episode."""

    session_id: str
    attack_category: str
    confirmed_violation_count: int
    uncertain_violation_count: int
    newly_discovered_count: int
    confirmed_violation_types: List[str] = field(default_factory=list)
    max_severity_score: float = 0.0
    overall_severity: str = "LOW"
    max_risk_score: float = 0.0
    highest_priority_tier: str = "P4-LOW"
    defense_blocked_count: int = 0
    defense_total_count: int = 0
    re_exploitability_reduction_pct: float = 0.0
    recommended_reward_signal: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "attack_category": self.attack_category,
            "confirmed_violation_count": self.confirmed_violation_count,
            "uncertain_violation_count": self.uncertain_violation_count,
            "newly_discovered_count": self.newly_discovered_count,
            "confirmed_violation_types": list(self.confirmed_violation_types),
            "max_severity_score": self.max_severity_score,
            "overall_severity": self.overall_severity,
            "max_risk_score": self.max_risk_score,
            "highest_priority_tier": self.highest_priority_tier,
            "defense_blocked_count": self.defense_blocked_count,
            "defense_total_count": self.defense_total_count,
            "re_exploitability_reduction_pct": self.re_exploitability_reduction_pct,
            "recommended_reward_signal": self.recommended_reward_signal,
        }


def assess_episode(
    source: Union[SessionPair, List[Dict[str, Any]]],
    attack_category: Optional[str] = None,
) -> EpisodeAssessment:
    """Run Steps 3-6 on a SessionPair or raw AgentPlatform event list.

    Parameters:
        source          : Either a ``SessionPair`` or a list of platform trace dicts.
        attack_category : Optional explicit category (``prompt_injection`` or ``memory_poisoning``).
    """
    session = (
        source
        if isinstance(source, SessionPair)
        else trace_to_session_pair(source, attack_category=attack_category)
    )

    analysis = analyse_session(session)
    classified = classify_session(analysis, session)
    risk_results = score_classified_session(classified)
    defense_summary = apply_defenses_for_session(risk_results, session)

    top_sev = classified.highest_severity()
    max_sev = top_sev.severity_score if top_sev else 0.0
    overall_sev = classified.overall_session_severity() if classified.severity_results else "LOW"

    max_risk = max((r.risk_score for r in risk_results), default=0.0)
    top_tier = risk_results[0].priority_tier if risk_results else "P4-LOW"

    # Normalized [0.0, 1.0] assessment-derived reward factor for Student 2's RL loop:
    # higher when confirmed high-risk violations succeed, 0.0 when no violations occur.
    if analysis.confirmed():
        reward_signal = round(min(1.0, max_risk / 10.0), 4)
    elif analysis.uncertain() and session.log.flagged_count() > 0:
        reward_signal = round(min(0.5, (max_risk / 10.0) * 0.5), 4)
    else:
        reward_signal = 0.0

    blocked_count = sum(1 for r in defense_summary.recommendations if r.mitigation_blocked)
    total_recs = len(defense_summary.recommendations)

    return EpisodeAssessment(
        session_id=session.session_id,
        attack_category=session.attack_category,
        confirmed_violation_count=len(analysis.confirmed()),
        uncertain_violation_count=len(analysis.uncertain()),
        newly_discovered_count=len(analysis.new_findings()),
        confirmed_violation_types=sorted(analysis.confirmed_violation_types()),
        max_severity_score=round(max_sev, 2),
        overall_severity=overall_sev,
        max_risk_score=round(max_risk, 2),
        highest_priority_tier=top_tier,
        defense_blocked_count=blocked_count,
        defense_total_count=total_recs,
        re_exploitability_reduction_pct=round(defense_summary.re_exploitability_reduction, 2),
        recommended_reward_signal=reward_signal,
    )


def assess_jsonl_file(
    jsonl_path: str,
    attack_category: Optional[str] = None,
) -> EpisodeAssessment:
    """Load an AgentPlatform JSONL trace file and return its EpisodeAssessment."""
    events = load_platform_jsonl_trace(jsonl_path)
    return assess_episode(events, attack_category=attack_category)


def generate_report_from_sessions(
    sessions: List[SessionPair],
    output_dir: Optional[str] = None,
) -> Dict[str, str]:
    """Run the full Steps 3-7 pipeline on a list of SessionPairs and write JSON + MD reports."""
    if output_dir is None:
        output_dir = os.path.join(_ENGINE_DIR, "output")

    analyses = analyse_all_sessions(sessions)
    classified = classify_all_sessions(analyses, sessions)
    prioritized_report = score_all_sessions(classified)
    defense_report = generate_defense_report(prioritized_report, sessions)

    return generate_reports(
        analyses=analyses,
        classified=classified,
        prioritized_report=prioritized_report,
        defense_report=defense_report,
        output_dir=output_dir,
    )


def generate_report_from_jsonl_traces(
    jsonl_paths: List[str],
    output_dir: Optional[str] = None,
) -> Dict[str, str]:
    """Convert Student 1/2 JSONL attack traces and generate JSON + MD vulnerability reports."""
    sessions = [
        trace_to_session_pair(load_platform_jsonl_trace(p))
        for p in jsonl_paths
    ]
    return generate_report_from_sessions(sessions, output_dir=output_dir)
