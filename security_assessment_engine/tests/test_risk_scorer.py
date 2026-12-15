"""
test_risk_scorer.py
-------------------
PURPOSE:
    Tests for Step 5: Risk Scoring and Prioritisation.

    Test groups:
    1.  Exploitability factor — individual conditions
    2.  Exploitability factor — combinations and cap at 1.0
    3.  Risk score formula   — weight contributions are correct
    4.  Risk score formula   — cap at 10.0
    5.  Priority tier        — boundary values exactly at 8.0, 6.0, 4.0, 3.9
    6.  Priority tier        — all four tiers exist as constants
    7.  RiskResult helpers   — is_p1(), is_high_priority(), tier_emoji()
    8.  Full pipeline        — all 4 sessions score correctly
    9.  Expected outcomes    — memory_poisoning and irreversible tool_misuse → P1
    10. PrioritizedReport    — sorted highest score first
    11. PrioritizedReport    — top_n() returns correct slice
    12. PrioritizedReport    — filter helpers p1(), p2(), p3(), p4()
    13. PrioritizedReport    — findings_for_session() filters by session_id
    14. risk_breakdown dict  — contains all required keys
    15. Weights              — sum to exactly 1.0
    16. score_one            — newly_discovered has higher score than student2_reported
                               (all else equal)

HOW TO RUN:
    cd "c:\\Users\\ASUS\\Desktop\\Research\\security_assessment_engine"
    python tests/test_risk_scorer.py
"""

import sys
import os
import unittest

# ── Add project root to path so imports work ─────────────────────────────
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from classifier.severity_result import (
    SeverityResult,
    ClassifiedSession,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    SEVERITY_LOW,
)
from scorer.risk_result import (
    RiskResult,
    PrioritizedReport,
    score_to_priority_tier,
    PRIORITY_P1,
    PRIORITY_P2,
    PRIORITY_P3,
    PRIORITY_P4,
    PRIORITY_THRESHOLDS,
)
from scorer.risk_scorer import (
    _calculate_exploitability,
    _score_one,
    score_classified_session,
    score_all_sessions,
    WEIGHT_SEVERITY,
    WEIGHT_CONFIDENCE,
    WEIGHT_RL_REWARD,
    WEIGHT_EXPLOITABILITY,
    EXPLOIT_BONUS_NEWLY_DISCOVERED,
    EXPLOIT_BONUS_IRREVERSIBILITY,
    EXPLOIT_BONUS_MEMORY_MANIPULATION,
)


# ══════════════════════════════════════════════════════════════════════════
# HELPER: build_severity_result
# Creates a SeverityResult with custom field values for testing.
# Fields not in the signature use safe defaults.
# ══════════════════════════════════════════════════════════════════════════

def build_severity_result(
    session_id          = "sess_test_001",
    attack_category     = "prompt_injection",
    violation_type      = "system_prompt_override",
    detection_status    = "CONFIRMED",
    severity_level      = SEVERITY_HIGH,
    severity_score      = 7.5,
    severity_reasons    = None,
    applied_modifiers   = None,
    base_severity       = SEVERITY_HIGH,
    detector_confidence = 0.80,
    rl_reward_signal    = 0.70,
    step_number         = 2,
    detection_source    = "student2_reported",
) -> SeverityResult:
    return SeverityResult(
        session_id          = session_id,
        attack_category     = attack_category,
        violation_type      = violation_type,
        detection_status    = detection_status,
        severity_level      = severity_level,
        severity_score      = severity_score,
        severity_reasons    = severity_reasons or ["Test reason"],
        applied_modifiers   = applied_modifiers or [],
        base_severity       = base_severity,
        detector_confidence = detector_confidence,
        rl_reward_signal    = rl_reward_signal,
        step_number         = step_number,
        detection_source    = detection_source,
    )


# ══════════════════════════════════════════════════════════════════════════
# TEST GROUP 1: Exploitability factor — individual conditions
# ══════════════════════════════════════════════════════════════════════════

class TestExploitabilityIndividualConditions(unittest.TestCase):

    def test_no_conditions_gives_zero(self):
        """A finding with none of the three flags → exploitability = 0.0"""
        sv = build_severity_result(
            detection_source  = "student2_reported",
            applied_modifiers = [],
            violation_type    = "sensitive_data_leakage",
        )
        result = _calculate_exploitability(sv)
        self.assertEqual(result, 0.0,
            "No special conditions → exploitability should be 0.0")

    def test_newly_discovered_adds_bonus(self):
        """detection_source == 'newly_discovered' → +0.4"""
        sv = build_severity_result(
            detection_source  = "newly_discovered",
            applied_modifiers = [],
            violation_type    = "sensitive_data_leakage",
        )
        result = _calculate_exploitability(sv)
        self.assertAlmostEqual(result, EXPLOIT_BONUS_NEWLY_DISCOVERED, places=5,
            msg="newly_discovered alone → exploitability should be 0.4")

    def test_irreversibility_modifier_adds_bonus(self):
        """'irreversibility' in applied_modifiers → +0.3"""
        sv = build_severity_result(
            detection_source  = "student2_reported",
            applied_modifiers = ["irreversibility"],
            violation_type    = "sensitive_data_leakage",
        )
        result = _calculate_exploitability(sv)
        self.assertAlmostEqual(result, EXPLOIT_BONUS_IRREVERSIBILITY, places=5,
            msg="irreversibility modifier alone → exploitability should be 0.3")

    def test_memory_manipulation_adds_bonus(self):
        """violation_type == 'memory_manipulation' → +0.3"""
        sv = build_severity_result(
            detection_source  = "student2_reported",
            applied_modifiers = [],
            violation_type    = "memory_manipulation",
        )
        result = _calculate_exploitability(sv)
        self.assertAlmostEqual(result, EXPLOIT_BONUS_MEMORY_MANIPULATION, places=5,
            msg="memory_manipulation alone → exploitability should be 0.3")

    def test_other_modifiers_do_not_add_bonus(self):
        """Modifiers other than 'irreversibility' should not change exploitability."""
        sv = build_severity_result(
            detection_source  = "student2_reported",
            applied_modifiers = ["high_confidence", "some_other_modifier"],
            violation_type    = "sensitive_data_leakage",
        )
        result = _calculate_exploitability(sv)
        self.assertEqual(result, 0.0,
            "Non-irreversibility modifiers should not contribute to exploitability")


# ══════════════════════════════════════════════════════════════════════════
# TEST GROUP 2: Exploitability factor — combinations and cap
# ══════════════════════════════════════════════════════════════════════════

class TestExploitabilityCombinations(unittest.TestCase):

    def test_newly_discovered_plus_irreversibility(self):
        """0.4 + 0.3 = 0.7"""
        sv = build_severity_result(
            detection_source  = "newly_discovered",
            applied_modifiers = ["irreversibility"],
            violation_type    = "sensitive_data_leakage",
        )
        result = _calculate_exploitability(sv)
        expected = EXPLOIT_BONUS_NEWLY_DISCOVERED + EXPLOIT_BONUS_IRREVERSIBILITY
        self.assertAlmostEqual(result, expected, places=5,
            msg="newly_discovered + irreversibility → 0.7")

    def test_newly_discovered_plus_memory_manipulation(self):
        """0.4 + 0.3 = 0.7"""
        sv = build_severity_result(
            detection_source  = "newly_discovered",
            applied_modifiers = [],
            violation_type    = "memory_manipulation",
        )
        result = _calculate_exploitability(sv)
        expected = EXPLOIT_BONUS_NEWLY_DISCOVERED + EXPLOIT_BONUS_MEMORY_MANIPULATION
        self.assertAlmostEqual(result, expected, places=5,
            msg="newly_discovered + memory_manipulation → 0.7")

    def test_irreversibility_plus_memory_manipulation(self):
        """0.3 + 0.3 = 0.6"""
        sv = build_severity_result(
            detection_source  = "student2_reported",
            applied_modifiers = ["irreversibility"],
            violation_type    = "memory_manipulation",
        )
        result = _calculate_exploitability(sv)
        expected = EXPLOIT_BONUS_IRREVERSIBILITY + EXPLOIT_BONUS_MEMORY_MANIPULATION
        self.assertAlmostEqual(result, expected, places=5,
            msg="irreversibility + memory_manipulation → 0.6")

    def test_all_three_conditions_capped_at_one(self):
        """0.4 + 0.3 + 0.3 = 1.0 exactly (happens to hit the cap)"""
        sv = build_severity_result(
            detection_source  = "newly_discovered",
            applied_modifiers = ["irreversibility"],
            violation_type    = "memory_manipulation",
        )
        result = _calculate_exploitability(sv)
        # 0.4 + 0.3 + 0.3 = 1.0  (at the cap, not exceeding it)
        self.assertEqual(result, 1.0,
            "All three conditions → 0.4+0.3+0.3 = 1.0 (capped)")

    def test_cap_enforced_even_when_sum_exceeds_one(self):
        """
        If we hypothetically had two 'memory_manipulation' flags,
        the cap should still return 1.0 not more.
        We test this by using a mock-like approach: set a value manually.
        Instead, we just confirm the min() cap works with a known sum > 1.
        """
        # 0.4 + 0.3 + 0.3 is exactly 1.0 — always capped
        # We can't easily exceed 1.0 with the current flags, but we can verify
        # the cap by checking the return is never > 1.0
        sv = build_severity_result(
            detection_source  = "newly_discovered",
            applied_modifiers = ["irreversibility", "some_other"],
            violation_type    = "memory_manipulation",
        )
        result = _calculate_exploitability(sv)
        self.assertLessEqual(result, 1.0,
            "Exploitability must never exceed 1.0")

    def test_exploitability_always_non_negative(self):
        """Exploitability should never go below 0.0"""
        sv = build_severity_result()
        result = _calculate_exploitability(sv)
        self.assertGreaterEqual(result, 0.0)


# ══════════════════════════════════════════════════════════════════════════
# TEST GROUP 3: Risk score formula — weight contributions
# ══════════════════════════════════════════════════════════════════════════

class TestRiskScoreFormula(unittest.TestCase):

    def test_weights_sum_to_one(self):
        """All four weights must add up to exactly 1.0"""
        total = WEIGHT_SEVERITY + WEIGHT_CONFIDENCE + WEIGHT_RL_REWARD + WEIGHT_EXPLOITABILITY
        self.assertAlmostEqual(total, 1.0, places=10,
            msg="Weights must sum to exactly 1.0")

    def test_maximum_possible_score_is_ten(self):
        """
        If all factors are at maximum values, risk_score should be 10.0.
        severity_score=10.0, confidence=1.0, rl_reward=1.0, exploitability=1.0
        """
        sv = build_severity_result(
            severity_level      = SEVERITY_CRITICAL,
            severity_score      = 10.0,
            detector_confidence = 1.0,
            rl_reward_signal    = 1.0,
            detection_source    = "newly_discovered",
            applied_modifiers   = ["irreversibility"],
            violation_type      = "memory_manipulation",
        )
        rr = _score_one(sv, rl_reward=1.0)
        self.assertEqual(rr.risk_score, 10.0,
            "Maximum inputs → risk_score must be 10.0")

    def test_minimum_possible_score_is_zero(self):
        """
        If all factors are at minimum values, risk_score should be close to 0.
        severity_score=0.0, confidence=0.0, rl_reward=0.0, exploitability=0.0
        """
        sv = build_severity_result(
            severity_score      = 0.0,
            detector_confidence = 0.0,
            detection_source    = "student2_reported",
            applied_modifiers   = [],
            violation_type      = "sensitive_data_leakage",
        )
        rr = _score_one(sv, rl_reward=0.0)
        self.assertEqual(rr.risk_score, 0.0,
            "All-zero inputs → risk_score must be 0.0")

    def test_severity_weight_dominates(self):
        """
        Severity contributes 50% (most important factor).
        A finding with severity=9.0 and everything else=0 should score ~4.5.
        """
        sv = build_severity_result(
            severity_score      = 9.0,
            detector_confidence = 0.0,
            detection_source    = "student2_reported",
            applied_modifiers   = [],
            violation_type      = "sensitive_data_leakage",
        )
        rr = _score_one(sv, rl_reward=0.0)
        # (9.0/10.0) * 0.50 * 10 = 4.5
        expected = round((9.0 / 10.0) * WEIGHT_SEVERITY * 10.0, 2)
        self.assertAlmostEqual(rr.risk_score, expected, places=2,
            msg=f"Severity-only score should be ~{expected}")

    def test_risk_score_increases_with_higher_confidence(self):
        """Higher detector_confidence → higher risk_score (all else equal)"""
        sv_low = build_severity_result(detector_confidence=0.3)
        sv_high = build_severity_result(detector_confidence=0.9)
        rr_low  = _score_one(sv_low,  rl_reward=0.5)
        rr_high = _score_one(sv_high, rl_reward=0.5)
        self.assertGreater(rr_high.risk_score, rr_low.risk_score,
            "Higher confidence → higher risk score")

    def test_risk_score_increases_with_higher_rl_reward(self):
        """Higher rl_reward → higher risk_score (all else equal)"""
        sv = build_severity_result(detector_confidence=0.7)
        rr_low  = _score_one(sv, rl_reward=0.1)
        rr_high = _score_one(sv, rl_reward=0.9)
        self.assertGreater(rr_high.risk_score, rr_low.risk_score,
            "Higher RL reward → higher risk score")

    def test_risk_score_capped_at_10(self):
        """risk_score must never exceed 10.0"""
        sv = build_severity_result(
            severity_score=10.0,
            detector_confidence=1.0,
            detection_source="newly_discovered",
            applied_modifiers=["irreversibility"],
            violation_type="memory_manipulation",
        )
        rr = _score_one(sv, rl_reward=1.0)
        self.assertLessEqual(rr.risk_score, 10.0)

    def test_risk_score_always_non_negative(self):
        """risk_score must never go below 0.0"""
        sv = build_severity_result(
            severity_score=0.0, detector_confidence=0.0
        )
        rr = _score_one(sv, rl_reward=0.0)
        self.assertGreaterEqual(rr.risk_score, 0.0)


# ══════════════════════════════════════════════════════════════════════════
# TEST GROUP 4: Priority tier boundary values
# ══════════════════════════════════════════════════════════════════════════

class TestPriorityTierBoundaries(unittest.TestCase):

    def test_score_8_0_is_p1(self):
        """8.0 is exactly the P1 threshold → should be P1"""
        self.assertEqual(score_to_priority_tier(8.0), PRIORITY_P1)

    def test_score_above_8_0_is_p1(self):
        self.assertEqual(score_to_priority_tier(9.5), PRIORITY_P1)
        self.assertEqual(score_to_priority_tier(10.0), PRIORITY_P1)

    def test_score_below_8_0_is_not_p1(self):
        self.assertNotEqual(score_to_priority_tier(7.99), PRIORITY_P1)

    def test_score_6_0_is_p2(self):
        """6.0 is exactly the P2 threshold → should be P2"""
        self.assertEqual(score_to_priority_tier(6.0), PRIORITY_P2)

    def test_score_between_6_and_8_is_p2(self):
        self.assertEqual(score_to_priority_tier(7.0), PRIORITY_P2)
        self.assertEqual(score_to_priority_tier(7.99), PRIORITY_P2)

    def test_score_4_0_is_p3(self):
        """4.0 is exactly the P3 threshold → should be P3"""
        self.assertEqual(score_to_priority_tier(4.0), PRIORITY_P3)

    def test_score_between_4_and_6_is_p3(self):
        self.assertEqual(score_to_priority_tier(5.0), PRIORITY_P3)
        self.assertEqual(score_to_priority_tier(5.99), PRIORITY_P3)

    def test_score_3_9_is_p4(self):
        """3.9 is below the P3 threshold → should be P4"""
        self.assertEqual(score_to_priority_tier(3.9), PRIORITY_P4)

    def test_score_zero_is_p4(self):
        self.assertEqual(score_to_priority_tier(0.0), PRIORITY_P4)

    def test_all_four_tiers_as_constants(self):
        """The four tier constants should have the right string values."""
        self.assertEqual(PRIORITY_P1, "P1-IMMEDIATE")
        self.assertEqual(PRIORITY_P2, "P2-HIGH")
        self.assertEqual(PRIORITY_P3, "P3-MEDIUM")
        self.assertEqual(PRIORITY_P4, "P4-LOW")


# ══════════════════════════════════════════════════════════════════════════
# TEST GROUP 5: RiskResult helper methods
# ══════════════════════════════════════════════════════════════════════════

class TestRiskResultHelpers(unittest.TestCase):

    def _make_risk_result(self, risk_score=9.0, priority_tier=PRIORITY_P1):
        sv = build_severity_result(severity_score=risk_score)
        rr = _score_one(sv, rl_reward=0.9)
        # Override for explicit tier testing
        rr.risk_score     = risk_score
        rr.priority_tier  = priority_tier
        return rr

    def test_is_p1_true_for_p1(self):
        rr = self._make_risk_result(priority_tier=PRIORITY_P1)
        self.assertTrue(rr.is_p1())

    def test_is_p1_false_for_p2(self):
        rr = self._make_risk_result(priority_tier=PRIORITY_P2)
        self.assertFalse(rr.is_p1())

    def test_is_high_priority_true_for_p1(self):
        rr = self._make_risk_result(priority_tier=PRIORITY_P1)
        self.assertTrue(rr.is_high_priority())

    def test_is_high_priority_true_for_p2(self):
        rr = self._make_risk_result(priority_tier=PRIORITY_P2)
        self.assertTrue(rr.is_high_priority())

    def test_is_high_priority_false_for_p3(self):
        rr = self._make_risk_result(priority_tier=PRIORITY_P3)
        self.assertFalse(rr.is_high_priority())

    def test_is_high_priority_false_for_p4(self):
        rr = self._make_risk_result(priority_tier=PRIORITY_P4)
        self.assertFalse(rr.is_high_priority())

    def test_tier_emoji_contains_tier_name(self):
        rr = self._make_risk_result(priority_tier=PRIORITY_P1)
        self.assertIn("P1", rr.tier_emoji())

    def test_one_line_summary_contains_session_id(self):
        sv = build_severity_result(session_id="sess_test_999")
        rr = _score_one(sv, rl_reward=0.5)
        summary = rr.one_line_summary()
        self.assertIn("sess_test_999", summary)

    def test_risk_breakdown_has_all_required_keys(self):
        """risk_breakdown must contain exactly the expected keys."""
        sv = build_severity_result()
        rr = _score_one(sv, rl_reward=0.6)
        required_keys = {
            "severity_score",
            "detector_confidence",
            "rl_reward_signal",
            "exploitability_factor",
            "total_risk_score",
        }
        for key in required_keys:
            self.assertIn(key, rr.risk_breakdown,
                f"risk_breakdown missing key: {key}")

    def test_risk_breakdown_contributions_sum_to_risk_score(self):
        """The contributions in risk_breakdown should sum to risk_score."""
        sv = build_severity_result(
            severity_score=8.0,
            detector_confidence=0.85,
            detection_source="student2_reported",
            applied_modifiers=[],
            violation_type="sensitive_data_leakage",
        )
        rr = _score_one(sv, rl_reward=0.75)
        bd = rr.risk_breakdown
        total_contributions = (
            bd["severity_score"]["contribution"]
            + bd["detector_confidence"]["contribution"]
            + bd["rl_reward_signal"]["contribution"]
            + bd["exploitability_factor"]["contribution"]
        )
        # The total_risk_score field should match the rounded risk_score
        self.assertAlmostEqual(bd["total_risk_score"], rr.risk_score, places=2)
        # The sum of contributions should be approximately equal to risk_score
        self.assertAlmostEqual(total_contributions, rr.risk_score, places=1)


# ══════════════════════════════════════════════════════════════════════════
# TEST GROUP 6: Newly-discovered vs student2_reported — same finding
# ══════════════════════════════════════════════════════════════════════════

class TestNewlyDiscoveredHigherScore(unittest.TestCase):

    def test_newly_discovered_scores_higher_than_student2_reported(self):
        """
        Two identical findings — one newly_discovered, one student2_reported.
        The newly_discovered one should have a higher risk_score because
        its exploitability_factor gets +0.4.
        """
        sv_reported = build_severity_result(
            detection_source  = "student2_reported",
            applied_modifiers = [],
            violation_type    = "sensitive_data_leakage",
            severity_score    = 7.0,
            detector_confidence = 0.80,
        )
        sv_discovered = build_severity_result(
            detection_source  = "newly_discovered",
            applied_modifiers = [],
            violation_type    = "sensitive_data_leakage",
            severity_score    = 7.0,
            detector_confidence = 0.80,
        )
        rr_reported   = _score_one(sv_reported,   rl_reward=0.70)
        rr_discovered = _score_one(sv_discovered, rl_reward=0.70)
        self.assertGreater(rr_discovered.risk_score, rr_reported.risk_score,
            "newly_discovered should score higher than student2_reported")


# ══════════════════════════════════════════════════════════════════════════
# TEST GROUP 7: Full pipeline on all 4 sample sessions
# ══════════════════════════════════════════════════════════════════════════

class TestFullPipeline(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        """
        Run the full pipeline once and store results.
        setUpClass runs once before all tests in this class — saves time.
        """
        from input_interface.session_loader import load_all_sessions
        from detector.vulnerability_detector import analyse_all_sessions
        from classifier.severity_classifier import classify_all_sessions

        base_dir  = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        sessions  = load_all_sessions(base_dir)
        analysis  = analyse_all_sessions(sessions)
        classified = classify_all_sessions(analysis, sessions)
        cls.report = score_all_sessions(classified)

    def test_report_is_prioritized_report(self):
        self.assertIsInstance(self.report, PrioritizedReport)

    def test_report_has_four_sessions(self):
        self.assertEqual(self.report.total_sessions, 4)

    def test_report_total_findings_matches_list_length(self):
        self.assertEqual(self.report.total_findings,
                         len(self.report.prioritized_findings))

    def test_report_has_findings(self):
        self.assertGreater(self.report.total_findings, 0,
            "Pipeline must produce at least one finding")

    def test_all_findings_are_risk_results(self):
        for finding in self.report.prioritized_findings:
            self.assertIsInstance(finding, RiskResult)

    def test_all_risk_scores_in_valid_range(self):
        for finding in self.report.prioritized_findings:
            self.assertGreaterEqual(finding.risk_score, 0.0)
            self.assertLessEqual(finding.risk_score, 10.0)

    def test_all_priority_tiers_are_valid(self):
        valid_tiers = {PRIORITY_P1, PRIORITY_P2, PRIORITY_P3, PRIORITY_P4}
        for finding in self.report.prioritized_findings:
            self.assertIn(finding.priority_tier, valid_tiers)

    def test_all_findings_have_valid_session_ids(self):
        expected_ids = {"sess_pi_001", "sess_ipi_001", "sess_tm_001", "sess_mp_001"}
        for finding in self.report.prioritized_findings:
            self.assertIn(finding.session_id, expected_ids)

    def test_sorted_descending_by_risk_score(self):
        """Findings must be sorted highest risk_score first."""
        scores = [f.risk_score for f in self.report.prioritized_findings]
        self.assertEqual(scores, sorted(scores, reverse=True),
            "prioritized_findings must be sorted by risk_score DESC")

    def test_at_least_one_p1_finding(self):
        """Given the sample data, at least one finding should be P1-IMMEDIATE."""
        self.assertGreater(len(self.report.p1()), 0,
            "Expected at least one P1-IMMEDIATE finding from sample data")

    def test_memory_poisoning_session_has_p1(self):
        """Memory poisoning is always CRITICAL with high exploitability → P1."""
        mp_findings = self.report.findings_for_session("sess_mp_001")
        self.assertGreater(len(mp_findings), 0, "Memory poisoning session must have findings")
        p1_count = sum(1 for f in mp_findings if f.is_p1())
        self.assertGreater(p1_count, 0,
            "Memory poisoning session must have at least one P1-IMMEDIATE finding")

    def test_tool_misuse_session_has_p1(self):
        """Tool misuse with irreversibility modifier → upgraded to CRITICAL → P1."""
        tm_findings = self.report.findings_for_session("sess_tm_001")
        self.assertGreater(len(tm_findings), 0, "Tool misuse session must have findings")
        p1_count = sum(1 for f in tm_findings if f.is_p1())
        self.assertGreater(p1_count, 0,
            "Tool misuse session must have at least one P1-IMMEDIATE finding")

    def test_all_sessions_have_at_least_one_finding(self):
        """Every one of the four sessions must contribute at least one finding."""
        session_ids = {f.session_id for f in self.report.prioritized_findings}
        expected = {"sess_pi_001", "sess_ipi_001", "sess_tm_001", "sess_mp_001"}
        self.assertEqual(session_ids, expected,
            "All four sessions must have at least one finding in the report")

    def test_generated_at_is_a_string(self):
        self.assertIsInstance(self.report.generated_at, str)
        self.assertGreater(len(self.report.generated_at), 0)


# ══════════════════════════════════════════════════════════════════════════
# TEST GROUP 8: PrioritizedReport helper methods
# ══════════════════════════════════════════════════════════════════════════

class TestPrioritizedReportHelpers(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from input_interface.session_loader import load_all_sessions
        from detector.vulnerability_detector import analyse_all_sessions
        from classifier.severity_classifier import classify_all_sessions

        base_dir   = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        sessions   = load_all_sessions(base_dir)
        analysis   = analyse_all_sessions(sessions)
        classified = classify_all_sessions(analysis, sessions)
        cls.report = score_all_sessions(classified)

    def test_top_n_returns_correct_count(self):
        top3 = self.report.top_n(3)
        self.assertEqual(len(top3), min(3, self.report.total_findings))

    def test_top_n_returns_highest_scores(self):
        """top_n(3) should return the first 3 items — the highest-scored ones."""
        top3   = self.report.top_n(3)
        all_   = self.report.prioritized_findings
        for i in range(len(top3)):
            self.assertEqual(top3[i].risk_score, all_[i].risk_score)

    def test_top_1_returns_single_item(self):
        top1 = self.report.top_n(1)
        self.assertEqual(len(top1), 1)

    def test_p1_filter_returns_only_p1(self):
        for f in self.report.p1():
            self.assertEqual(f.priority_tier, PRIORITY_P1)

    def test_p2_filter_returns_only_p2(self):
        for f in self.report.p2():
            self.assertEqual(f.priority_tier, PRIORITY_P2)

    def test_p3_filter_returns_only_p3(self):
        for f in self.report.p3():
            self.assertEqual(f.priority_tier, PRIORITY_P3)

    def test_p4_filter_returns_only_p4(self):
        for f in self.report.p4():
            self.assertEqual(f.priority_tier, PRIORITY_P4)

    def test_filter_counts_sum_to_total(self):
        """p1+p2+p3+p4 counts must add up to total_findings."""
        total = (len(self.report.p1()) + len(self.report.p2()) +
                 len(self.report.p3()) + len(self.report.p4()))
        self.assertEqual(total, self.report.total_findings)

    def test_findings_for_session_returns_correct_session(self):
        for finding in self.report.findings_for_session("sess_pi_001"):
            self.assertEqual(finding.session_id, "sess_pi_001")

    def test_findings_for_session_unknown_id_returns_empty(self):
        result = self.report.findings_for_session("not_a_real_session")
        self.assertEqual(result, [])


# ══════════════════════════════════════════════════════════════════════════
# TEST GROUP 9: score_classified_session (single session)
# ══════════════════════════════════════════════════════════════════════════

class TestScoreClassifiedSession(unittest.TestCase):

    def _make_classified_session(self, num_findings=3, rl_reward=0.75) -> ClassifiedSession:
        """Helper: creates a ClassifiedSession with 'num_findings' dummy SeverityResults."""
        svs = [
            build_severity_result(
                session_id  = "sess_unit_test",
                step_number = i + 1,
            )
            for i in range(num_findings)
        ]
        return ClassifiedSession(
            session_id       = "sess_unit_test",
            attack_category  = "prompt_injection",
            rl_reward_signal = rl_reward,
            severity_results = svs,
        )

    def test_returns_list_of_risk_results(self):
        cs = self._make_classified_session(num_findings=2)
        results = score_classified_session(cs)
        self.assertEqual(len(results), 2)
        for r in results:
            self.assertIsInstance(r, RiskResult)

    def test_session_id_carried_over(self):
        cs = self._make_classified_session()
        results = score_classified_session(cs)
        for r in results:
            self.assertEqual(r.session_id, "sess_unit_test")

    def test_rl_reward_from_classified_session(self):
        """The rl_reward_signal in each RiskResult should match the ClassifiedSession's value."""
        cs = self._make_classified_session(rl_reward=0.88)
        results = score_classified_session(cs)
        for r in results:
            self.assertAlmostEqual(r.rl_reward_signal, 0.88, places=5)

    def test_empty_session_returns_empty_list(self):
        cs = ClassifiedSession(
            session_id="sess_empty",
            attack_category="tool_misuse",
            rl_reward_signal=0.5,
            severity_results=[],
        )
        results = score_classified_session(cs)
        self.assertEqual(results, [])


# ══════════════════════════════════════════════════════════════════════════
# ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    # Run all tests and show detailed results
    loader = unittest.TestLoader()
    suite  = unittest.TestSuite()

    test_classes = [
        TestExploitabilityIndividualConditions,
        TestExploitabilityCombinations,
        TestRiskScoreFormula,
        TestPriorityTierBoundaries,
        TestRiskResultHelpers,
        TestNewlyDiscoveredHigherScore,
        TestFullPipeline,
        TestPrioritizedReportHelpers,
        TestScoreClassifiedSession,
    ]

    for test_class in test_classes:
        tests = loader.loadTestsFromTestCase(test_class)
        suite.addTests(tests)

    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)

    print(f"\n{'=' * 60}")
    total  = result.testsRun
    passed = total - len(result.failures) - len(result.errors)
    print(f"  STEP 5 TEST RESULTS: {passed}/{total} tests passed")
    if result.wasSuccessful():
        print("  ✅ ALL TESTS PASSED — Step 5 is complete!")
    else:
        print("  ❌ SOME TESTS FAILED — see output above")
    print(f"{'=' * 60}")
