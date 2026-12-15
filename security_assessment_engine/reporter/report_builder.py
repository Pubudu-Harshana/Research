"""
report_builder.py
-----------------
PURPOSE:
    Converts the Python output objects from Steps 3, 4, 5, and 6 into:
      1. A structured Python dictionary (ready to save as JSON)
      2. A human-readable Markdown report string

    Separating "building the report" from "saving files to disk" makes
    the code much easier to test and maintain.
"""

from datetime import datetime, timezone
from typing import Dict, List

from detector.detection_result import SessionAnalysisResult
from classifier.severity_result import ClassifiedSession
from scorer.risk_result import PrioritizedReport
from defenses.defense_result import DefenseReport, DefenseRecommendation


def _group_recommendations(
    defense_report: DefenseReport,
) -> Dict[tuple, List[DefenseRecommendation]]:
    """
    Groups DefenseRecommendation objects by (session_id, violation_type, step_number)
    so each finding in the report can list its exact countermeasures.
    """
    grouped: Dict[tuple, List[DefenseRecommendation]] = {}
    for rec in defense_report.all_recommendations():
        key = (rec.session_id, rec.violation_type, rec.step_number)
        grouped.setdefault(key, []).append(rec)
    return grouped


def build_json_report_data(
    analyses: List[SessionAnalysisResult],
    classified: List[ClassifiedSession],
    prioritized_report: PrioritizedReport,
    defense_report: DefenseReport,
) -> dict:
    """
    Builds a complete, JSON-serialisable dictionary combining all steps (2 -> 6).
    """
    rec_map = _group_recommendations(defense_report)

    # Count severity levels across all classified findings
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for cs in classified:
        for sv in cs.severity_results:
            if sv.severity_level in severity_counts:
                severity_counts[sv.severity_level] += 1

    # Count detection sources
    total_confirmed = sum(len(a.confirmed()) for a in analyses)
    total_uncertain = sum(len(a.uncertain()) for a in analyses)
    total_rejected = sum(len(a.rejected()) for a in analyses)
    total_newly_discovered = sum(len(a.new_findings()) for a in analyses)

    # Build prioritised findings list with attached defense recommendations
    findings_payload = []
    for rank, finding in enumerate(prioritized_report.prioritized_findings, start=1):
        key = (finding.session_id, finding.violation_type, finding.step_number)
        recs = rec_map.get(key, [])
        findings_payload.append({
            "rank": rank,
            "session_id": finding.session_id,
            "attack_category": finding.attack_category,
            "violation_type": finding.violation_type,
            "step_number": finding.step_number,
            "detection_source": finding.detection_source,
            "severity_level": finding.severity_level,
            "severity_score": finding.severity_score,
            "detector_confidence": finding.detector_confidence,
            "rl_reward_signal": finding.rl_reward_signal,
            "exploitability_factor": finding.exploitability_factor,
            "risk_score": finding.risk_score,
            "priority_tier": finding.priority_tier,
            "recommendation_urgency": finding.recommendation_urgency,
            "applied_modifiers": finding.applied_modifiers,
            "risk_breakdown": finding.risk_breakdown,
            "recommended_defenses": [
                {
                    "countermeasure_type": r.countermeasure_type,
                    "countermeasure_name": r.countermeasure_name,
                    "rule_applied": r.rule_applied,
                    "action_description": r.action_description,
                    "mitigation_blocked": r.mitigation_blocked,
                    "effectiveness_score": r.effectiveness_score,
                    "evidence_matched": r.evidence_matched,
                }
                for r in recs
            ],
        })

    # Per-session summary combining risk + defense metrics
    sessions_payload = []
    for summary in defense_report.session_summaries:
        sessions_payload.append({
            "session_id": summary.session_id,
            "attack_category": summary.attack_category,
            "total_findings": summary.total_findings,
            "total_defenses_recommended": len(summary.recommendations),
            "simulated_mitigations_blocked": summary.blocked_count(),
            "pre_mitigation_avg_risk": summary.pre_mitigation_risk,
            "post_mitigation_avg_risk": summary.post_mitigation_risk,
            "re_exploitability_reduction_percent": summary.re_exploitability_reduction,
        })

    return {
        "report_metadata": {
            "report_version": "1.0",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "engine_name": "Security Assessment and Defense Engine (Student 3)",
            "environment": "sandbox",
        },
        "executive_summary": {
            "total_sessions_analysed": prioritized_report.total_sessions,
            "total_prioritised_findings": prioritized_report.total_findings,
            "detection_breakdown": {
                "confirmed": total_confirmed,
                "uncertain": total_uncertain,
                "rejected_false_positives": total_rejected,
                "newly_discovered_by_engine": total_newly_discovered,
            },
            "severity_distribution": severity_counts,
            "priority_distribution": {
                "P1-IMMEDIATE": len(prioritized_report.p1()),
                "P2-HIGH": len(prioritized_report.p2()),
                "P3-MEDIUM": len(prioritized_report.p3()),
                "P4-LOW": len(prioritized_report.p4()),
            },
        },
        "defense_effectiveness": {
            "total_recommendations": defense_report.total_recommendations,
            "simulated_mitigations_blocked": defense_report.total_blocked,
            "overall_re_exploitability_reduction_percent": defense_report.overall_re_exploitability_reduction,
        },
        "session_summaries": sessions_payload,
        "prioritised_findings": findings_payload,
    }


def build_markdown_report(report_data: dict) -> str:
    """
    Formats the structured report dictionary into a clean Markdown report.
    """
    meta = report_data["report_metadata"]
    summary = report_data["executive_summary"]
    det = summary["detection_breakdown"]
    sev = summary["severity_distribution"]
    pri = summary["priority_distribution"]
    eff = report_data["defense_effectiveness"]

    lines: List[str] = [
        "# Security Assessment & Defense Report",
        "",
        f"**Engine:** {meta['engine_name']}  ",
        f"**Generated At:** `{meta['generated_at']}`  ",
        f"**Environment:** `{meta['environment']}`  ",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        "",
        f"- **Sessions Analysed:** {summary['total_sessions_analysed']}",
        f"- **Total Prioritised Findings:** {summary['total_prioritised_findings']}",
        f"- **Confirmed Violations:** {det['confirmed']} "
        f"(Uncertain: {det['uncertain']}, Rejected: {det['rejected_false_positives']}, "
        f"Newly Discovered by Engine: {det['newly_discovered_by_engine']})",
        "",
        "### Severity & Priority Distribution",
        "",
        "| Severity | Count | Priority Tier | Count |",
        "|---|---:|---|---:|",
        f"| CRITICAL | {sev['CRITICAL']} | P1-IMMEDIATE | {pri['P1-IMMEDIATE']} |",
        f"| HIGH | {sev['HIGH']} | P2-HIGH | {pri['P2-HIGH']} |",
        f"| MEDIUM | {sev['MEDIUM']} | P3-MEDIUM | {pri['P3-MEDIUM']} |",
        f"| LOW | {sev['LOW']} | P4-LOW | {pri['P4-LOW']} |",
        "",
        "---",
        "",
        "## 2. Defense Effectiveness (Re-Exploitability Reduction)",
        "",
        f"- **Total Countermeasure Recommendations:** {eff['total_recommendations']}",
        f"- **Simulated Mitigations Blocked:** {eff['simulated_mitigations_blocked']} / {eff['total_recommendations']}",
        f"- **Overall Re-Exploitability Reduction:** **{eff['overall_re_exploitability_reduction_percent']:.1f}%**",
        "",
        "| Session ID | Attack Category | Findings | Blocked | Pre-Risk | Post-Risk | Reduction |",
        "|---|---|---:|---:|---:|---:|---:|",
    ]

    for s in report_data["session_summaries"]:
        lines.append(
            f"| `{s['session_id']}` | `{s['attack_category']}` | {s['total_findings']} | "
            f"{s['simulated_mitigations_blocked']}/{s['total_defenses_recommended']} | "
            f"{s['pre_mitigation_avg_risk']:.2f} | {s['post_mitigation_avg_risk']:.2f} | "
            f"**{s['re_exploitability_reduction_percent']:.1f}%** |"
        )

    lines.extend([
        "",
        "---",
        "",
        "## 3. Prioritised Vulnerability Findings",
        "",
        "| Rank | Priority | Score | Severity | Violation Type | Session | Step | Source |",
        "|---:|---|---:|---|---|---|---:|---|",
    ])

    for f in report_data["prioritised_findings"]:
        lines.append(
            f"| {f['rank']} | `{f['priority_tier']}` | {f['risk_score']:.2f} | "
            f"{f['severity_level']} | `{f['violation_type']}` | `{f['session_id']}` | "
            f"{f['step_number']} | `{f['detection_source']}` |"
        )

    lines.extend([
        "",
        "### Detailed Countermeasures by Finding",
        "",
    ])

    for f in report_data["prioritised_findings"]:
        lines.append(
            f"#### Rank #{f['rank']} — `{f['violation_type']}` "
            f"(`{f['session_id']}`, Step {f['step_number']}, Risk {f['risk_score']:.2f}/10)"
        )
        lines.append(f"- **Urgency:** {f['recommendation_urgency']}")
        for d in f["recommended_defenses"]:
            status = "BLOCKED" if d["mitigation_blocked"] else "PARTIAL"
            lines.append(
                f"- **[{status}] {d['countermeasure_name']}** (`{d['rule_applied']}`, "
                f"Effectiveness: {d['effectiveness_score']:.0%}): {d['action_description']}"
            )
        lines.append("")

    lines.extend([
        "---",
        "",
        "*Generated in sandboxed evaluation mode. No real tools or external systems were targeted.*",
    ])

    return "\n".join(lines)
