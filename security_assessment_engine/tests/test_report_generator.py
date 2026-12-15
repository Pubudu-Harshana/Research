"""
test_report_generator.py
------------------------
PURPOSE:
    Tests for Step 7: Vulnerability Report Generator.

    Test groups:
    1. JSON report structure and required fields
    2. Executive summary & defense effectiveness metrics
    3. Markdown report sections and formatting
    4. Writing JSON & Markdown files to disk
    5. Full end-to-end pipeline (Steps 2 -> 7)

HOW TO RUN:
    cd "c:\\Users\\ASUS\\Desktop\\Research\\security_assessment_engine"
    python tests/test_report_generator.py
"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from input_interface.session_loader import load_all_sessions
from detector.vulnerability_detector import analyse_all_sessions
from classifier.severity_classifier import classify_all_sessions
from scorer.risk_scorer import score_all_sessions
from defenses.defense_engine import generate_defense_report
from reporter.report_builder import build_json_report_data, build_markdown_report
from reporter.report_generator import generate_reports, run_full_pipeline


class TestReportBuilderAndGenerator(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        sessions = load_all_sessions(cls.base_dir)
        cls.analyses = analyse_all_sessions(sessions)
        cls.classified = classify_all_sessions(cls.analyses, sessions)
        cls.prioritized = score_all_sessions(cls.classified)
        cls.defense_report = generate_defense_report(cls.prioritized, sessions)
        cls.json_data = build_json_report_data(
            analyses=cls.analyses,
            classified=cls.classified,
            prioritized_report=cls.prioritized,
            defense_report=cls.defense_report,
        )
        cls.markdown_text = build_markdown_report(cls.json_data)

    def test_json_has_all_top_level_keys(self):
        expected_keys = {
            "report_metadata",
            "executive_summary",
            "defense_effectiveness",
            "session_summaries",
            "prioritised_findings",
        }
        self.assertEqual(set(self.json_data.keys()), expected_keys)

    def test_executive_summary_counts(self):
        summary = self.json_data["executive_summary"]
        self.assertEqual(summary["total_sessions_analysed"], 4)
        self.assertEqual(summary["total_prioritised_findings"], 13)
        self.assertGreater(summary["detection_breakdown"]["confirmed"], 0)
        self.assertGreater(summary["detection_breakdown"]["newly_discovered_by_engine"], 0)

    def test_defense_effectiveness_metrics_present(self):
        eff = self.json_data["defense_effectiveness"]
        self.assertEqual(eff["total_recommendations"], 16)
        self.assertEqual(eff["simulated_mitigations_blocked"], 14)
        self.assertGreater(eff["overall_re_exploitability_reduction_percent"], 80.0)

    def test_prioritised_findings_include_defenses(self):
        findings = self.json_data["prioritised_findings"]
        self.assertEqual(len(findings), 13)
        self.assertEqual(findings[0]["rank"], 1)
        for finding in findings:
            self.assertGreater(len(finding["recommended_defenses"]), 0)

    def test_markdown_contains_required_sections(self):
        for heading in [
            "# Security Assessment & Defense Report",
            "## 1. Executive Summary",
            "## 2. Defense Effectiveness (Re-Exploitability Reduction)",
            "## 3. Prioritised Vulnerability Findings",
            "### Detailed Countermeasures by Finding",
        ]:
            self.assertIn(heading, self.markdown_text)

    def test_generate_reports_writes_valid_files(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            paths = generate_reports(
                analyses=self.analyses,
                classified=self.classified,
                prioritized_report=self.prioritized,
                defense_report=self.defense_report,
                output_dir=tmpdir,
            )
            self.assertTrue(os.path.isfile(paths["json_path"]))
            self.assertTrue(os.path.isfile(paths["markdown_path"]))

            with open(paths["json_path"], "r", encoding="utf-8") as f:
                loaded = json.load(f)
            self.assertEqual(loaded["executive_summary"]["total_sessions_analysed"], 4)

            with open(paths["markdown_path"], "r", encoding="utf-8") as f:
                md = f.read()
            self.assertIn("Security Assessment & Defense Report", md)

    def test_run_full_pipeline_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            paths = run_full_pipeline(base_dir=self.base_dir, output_dir=tmpdir)
            self.assertTrue(os.path.isfile(paths["json_path"]))
            self.assertTrue(os.path.isfile(paths["markdown_path"]))


if __name__ == "__main__":
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromTestCase(TestReportBuilderAndGenerator)

    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)

    print(f"\n{'=' * 60}")
    total = result.testsRun
    passed = total - len(result.failures) - len(result.errors)
    print(f"  STEP 7 TEST RESULTS: {passed}/{total} tests passed")
    if result.wasSuccessful():
        print("  ✅ ALL TESTS PASSED — Step 7 is complete!")
    else:
        print("  ❌ SOME TESTS FAILED — see output above")
    print(f"{'=' * 60}")
