"""
report_generator.py
-------------------
PURPOSE:
    Step 7 of the Security Assessment and Defense Engine.

    Generates and saves the final vulnerability reports in TWO formats:
      1. JSON     (`output/vulnerability_report.json`) — machine-readable
      2. Markdown (`output/vulnerability_report.md`)   — human-readable

    Also acts as the full end-to-end pipeline entry point (Steps 2 -> 7).

HOW TO RUN (from security_assessment_engine/):
    python reporter/report_generator.py
"""

import json
import os
import sys
from typing import Dict, List

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detector.detection_result import SessionAnalysisResult
from classifier.severity_result import ClassifiedSession
from scorer.risk_result import PrioritizedReport
from defenses.defense_result import DefenseReport
from reporter.report_builder import build_json_report_data, build_markdown_report


def generate_reports(
    analyses: List[SessionAnalysisResult],
    classified: List[ClassifiedSession],
    prioritized_report: PrioritizedReport,
    defense_report: DefenseReport,
    output_dir: str,
) -> Dict[str, str]:
    """
    Builds and writes both the JSON and Markdown vulnerability reports
    into `output_dir`.

    Returns:
        Dictionary with keys 'json_path' and 'markdown_path'.
    """
    os.makedirs(output_dir, exist_ok=True)

    report_data = build_json_report_data(
        analyses=analyses,
        classified=classified,
        prioritized_report=prioritized_report,
        defense_report=defense_report,
    )
    markdown_text = build_markdown_report(report_data)

    json_path = os.path.join(output_dir, "vulnerability_report.json")
    md_path = os.path.join(output_dir, "vulnerability_report.md")

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report_data, f, indent=2, ensure_ascii=False)

    with open(md_path, "w", encoding="utf-8") as f:
        f.write(markdown_text)

    return {
        "json_path": json_path,
        "markdown_path": md_path,
    }


def run_full_pipeline(base_dir: str, output_dir: str = None) -> Dict[str, str]:
    """
    Runs the complete Security Assessment & Defense Engine pipeline (Steps 2 -> 7).
    """
    from input_interface.session_loader import load_all_sessions
    from detector.vulnerability_detector import analyse_all_sessions
    from classifier.severity_classifier import classify_all_sessions
    from scorer.risk_scorer import score_all_sessions
    from defenses.defense_engine import generate_defense_report

    if output_dir is None:
        output_dir = os.path.join(base_dir, "output")

    sessions = load_all_sessions(base_dir)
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


if __name__ == "__main__":
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    output_dir = os.path.join(base_dir, "output")

    print("=" * 76)
    print("  SECURITY ASSESSMENT ENGINE — Step 7: Vulnerability Report Generator")
    print("=" * 76)

    paths = run_full_pipeline(base_dir=base_dir, output_dir=output_dir)

    print("\n  ✅ Reports generated successfully:")
    print(f"     • JSON Report     : {paths['json_path']}")
    print(f"     • Markdown Report : {paths['markdown_path']}")
    print("=" * 76)
