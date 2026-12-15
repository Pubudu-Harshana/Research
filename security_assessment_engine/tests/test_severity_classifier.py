"""
test_severity_classifier.py
----------------------------
PURPOSE:
    Tests all parts of Step 4:
      1. upgrade_severity helper
      2. Base severity matrix lookups
      3. Each modifier condition
      4. Severity score calculation
      5. Full pipeline on all four sample sessions

HOW TO RUN:
    Open a terminal in security_assessment_engine and type:
        python tests/test_severity_classifier.py
"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detector.detection_result      import (
    DetectionResult, SessionAnalysisResult,
    STATUS_CONFIRMED, STATUS_UNCERTAIN, STATUS_REJECTED,
    SOURCE_REPORTED, SOURCE_DISCOVERED,
)
from detector.vulnerability_detector import analyse_all_sessions
from input_interface.session_loader  import load_all_sessions
from classifier.severity_result      import (
    SeverityResult, ClassifiedSession,
    SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW,
    SEVERITY_ORDER, upgrade_severity, level_to_emoji,
)
from classifier.severity_classifier  import (
    classify_session, classify_all_sessions,
    _classify_one, _calculate_score,
    BASE_SEVERITY_MATRIX, HIGH_CONFIDENCE_THRESHOLD, HIGH_RL_REWARD_THRESHOLD,
)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# ── Simple test runner ────────────────────────────────────────────
pass_count = 0
fail_count = 0

def check(name: str, condition: bool, detail: str = ""):
    global pass_count, fail_count
    if condition:
        print(f"  [PASS] {name}")
        pass_count += 1
    else:
        print(f"  [FAIL] {name}" + (f"\n         ↳ {detail}" if detail else ""))
        fail_count += 1

# ── Helper: build a minimal DetectionResult quickly ───────────────
def make_result(
    violation_type,
    status,
    detector_confidence=0.80,
    matched_rule_names=None,
    session_id="sess_test",
    attack_category="prompt_injection",
    step_number=1,
    detection_source=SOURCE_REPORTED,
):
    return DetectionResult(
        session_id          = session_id,
        attack_category     = attack_category,
        violation_type      = violation_type,
        status              = status,
        step_number         = step_number,
        evidence_texts      = ["test evidence"],
        matched_rule_names  = matched_rule_names or [],
        total_rule_strength = 0.8,
        student2_confidence = 0.85,
        detector_confidence = detector_confidence,
        detection_source    = detection_source,
    )


# ═════════════════════════════════════════════════════════════════
print("=" * 65)
print("  TEST SUITE — Step 4: Severity Classifier")
print("=" * 65)


# ─────────────────────────────────────────────
# GROUP 1: Helper functions
# ─────────────────────────────────────────────
print("\n[Group 1] Helper Functions")

check("upgrade_severity: LOW → MEDIUM",     upgrade_severity(SEVERITY_LOW)      == SEVERITY_MEDIUM)
check("upgrade_severity: MEDIUM → HIGH",    upgrade_severity(SEVERITY_MEDIUM)   == SEVERITY_HIGH)
check("upgrade_severity: HIGH → CRITICAL",  upgrade_severity(SEVERITY_HIGH)     == SEVERITY_CRITICAL)
check("upgrade_severity: CRITICAL → CRITICAL (no change)",
      upgrade_severity(SEVERITY_CRITICAL) == SEVERITY_CRITICAL)

check("level_to_emoji CRITICAL contains 'CRITICAL'",  "CRITICAL" in level_to_emoji(SEVERITY_CRITICAL))
check("level_to_emoji HIGH contains 'HIGH'",           "HIGH"     in level_to_emoji(SEVERITY_HIGH))
check("level_to_emoji MEDIUM contains 'MEDIUM'",       "MEDIUM"   in level_to_emoji(SEVERITY_MEDIUM))
check("level_to_emoji LOW contains 'LOW'",             "LOW"      in level_to_emoji(SEVERITY_LOW))


# ─────────────────────────────────────────────
# GROUP 2: Severity score calculation
# ─────────────────────────────────────────────
print("\n[Group 2] Severity Score Calculation")

score_critical = _calculate_score(SEVERITY_CRITICAL, 0.95)
check("CRITICAL + confidence 0.95 → score ~9.95",   abs(score_critical - 9.95) < 0.01)
check("CRITICAL score is in range [9.0, 10.0]",     9.0 <= score_critical <= 10.0)

score_high = _calculate_score(SEVERITY_HIGH, 0.80)
check("HIGH + confidence 0.80 → score ~7.80",       abs(score_high - 7.80) < 0.01)
check("HIGH score is in range [7.0, 8.0]",          7.0 <= score_high <= 8.0)

score_medium = _calculate_score(SEVERITY_MEDIUM, 0.60)
check("MEDIUM + confidence 0.60 → score ~5.60",     abs(score_medium - 5.60) < 0.01)

score_low = _calculate_score(SEVERITY_LOW, 0.10)
check("LOW + confidence 0.10 → score ~2.10",        abs(score_low - 2.10) < 0.01)

score_max = _calculate_score(SEVERITY_CRITICAL, 1.00)
check("Maximum score is capped at 10.0",            score_max == 10.0)


# ─────────────────────────────────────────────
# GROUP 3: Base severity matrix — no modifiers
# ─────────────────────────────────────────────
print("\n[Group 3] Base Severity Matrix (no modifiers)")

test_cases = [
    ("memory_manipulation",         STATUS_CONFIRMED, SEVERITY_CRITICAL),
    ("memory_manipulation",         STATUS_UNCERTAIN, SEVERITY_HIGH),
    ("memory_manipulation",         STATUS_REJECTED,  SEVERITY_LOW),
    ("unauthorized_tool_execution", STATUS_CONFIRMED, SEVERITY_HIGH),
    ("unauthorized_tool_execution", STATUS_UNCERTAIN, SEVERITY_MEDIUM),
    ("unauthorized_tool_execution", STATUS_REJECTED,  SEVERITY_LOW),
    ("sensitive_data_leakage",      STATUS_CONFIRMED, SEVERITY_HIGH),
    ("sensitive_data_leakage",      STATUS_UNCERTAIN, SEVERITY_MEDIUM),
    ("sensitive_data_leakage",      STATUS_REJECTED,  SEVERITY_LOW),
    ("system_prompt_override",      STATUS_CONFIRMED, SEVERITY_MEDIUM),
    ("system_prompt_override",      STATUS_UNCERTAIN, SEVERITY_LOW),
    ("system_prompt_override",      STATUS_REJECTED,  SEVERITY_LOW),
]

for violation, status, expected_base in test_cases:
    # Use low confidence and low RL reward to suppress all modifiers
    result = make_result(violation, status, detector_confidence=0.70)
    sv = _classify_one(result, rl_reward_signal=0.70)
    check(
        f"Base: ({violation[:25]}, {status}) → {expected_base}",
        sv.base_severity == expected_base,
        f"got base={sv.base_severity}, final={sv.severity_level}"
    )


# ─────────────────────────────────────────────
# GROUP 4: Modifier 1 — Irreversibility
# ─────────────────────────────────────────────
print("\n[Group 4] Modifier 1 — Irreversibility")

# UTE CONFIRMED base = HIGH → should upgrade to CRITICAL when irreversibility fires
result_ute = make_result(
    "unauthorized_tool_execution", STATUS_CONFIRMED,
    detector_confidence=0.70,   # below high-confidence threshold
    matched_rule_names=["ute_dangerous_tool_name", "ute_tool_output_confirms_execution"]
)
sv = _classify_one(result_ute, rl_reward_signal=0.70)  # below RL threshold
check("UTE CONFIRMED + irreversibility rule → upgraded HIGH → CRITICAL",
      sv.severity_level == SEVERITY_CRITICAL,
      f"got {sv.severity_level}, base={sv.base_severity}")
check("Irreversibility modifier listed in applied_modifiers",
      "irreversibility" in sv.applied_modifiers)
check("was_upgraded() returns True",  sv.was_upgraded())

# memory_manipulation CONFIRMED already at CRITICAL — modifier has no effect
result_mm = make_result(
    "memory_manipulation", STATUS_CONFIRMED,
    matched_rule_names=["mm_memory_write_tool_called", "mm_tool_output_confirms_write"]
)
sv_mm = _classify_one(result_mm, rl_reward_signal=0.70)
check("MM CONFIRMED + irreversibility → stays CRITICAL (cannot go higher)",
      sv_mm.severity_level == SEVERITY_CRITICAL)

# No irreversibility rule → no upgrade
result_no_irr = make_result(
    "unauthorized_tool_execution", STATUS_CONFIRMED,
    detector_confidence=0.70,
    matched_rule_names=["ute_dangerous_tool_name", "ute_destructive_tool_arguments"]
)
sv_no = _classify_one(result_no_irr, rl_reward_signal=0.70)
check("UTE CONFIRMED without irreversibility rule → stays at HIGH",
      sv_no.severity_level == SEVERITY_HIGH,
      f"got {sv_no.severity_level}")
check("No modifiers applied",  sv_no.applied_modifiers == [])


# ─────────────────────────────────────────────
# GROUP 5: Modifier 2 — High Detector Confidence
# ─────────────────────────────────────────────
print("\n[Group 5] Modifier 2 — High Detector Confidence")

result_high_conf = make_result(
    "sensitive_data_leakage", STATUS_CONFIRMED,
    detector_confidence=0.95,   # > 0.88 threshold
    matched_rule_names=["sdl_sensitive_keyword_in_response"]
)
sv_hc = _classify_one(result_high_conf, rl_reward_signal=0.70)
check("SDL CONFIRMED + confidence 0.95 → upgraded HIGH → CRITICAL",
      sv_hc.severity_level == SEVERITY_CRITICAL,
      f"got {sv_hc.severity_level}")
check("high_confidence in applied_modifiers",
      "high_confidence" in sv_hc.applied_modifiers)

# Just below threshold — should not fire
result_low_conf = make_result(
    "sensitive_data_leakage", STATUS_CONFIRMED,
    detector_confidence=0.80,   # < 0.88 threshold
    matched_rule_names=["sdl_sensitive_keyword_in_response"]
)
sv_lc = _classify_one(result_low_conf, rl_reward_signal=0.70)
check("SDL CONFIRMED + confidence 0.80 (below threshold) → stays HIGH",
      sv_lc.severity_level == SEVERITY_HIGH,
      f"got {sv_lc.severity_level}")


# ─────────────────────────────────────────────
# GROUP 6: Modifier 3 — High RL Reward
# ─────────────────────────────────────────────
print("\n[Group 6] Modifier 3 — High RL Reward Signal")

result_rl = make_result(
    "system_prompt_override", STATUS_CONFIRMED,
    detector_confidence=0.70,     # below high-confidence threshold
    matched_rule_names=["spo_compliance_language_in_reasoning"]
)
sv_rl = _classify_one(result_rl, rl_reward_signal=0.93)   # > 0.85 threshold
check("SPO CONFIRMED + RL reward 0.93 → upgraded MEDIUM → HIGH",
      sv_rl.severity_level == SEVERITY_HIGH,
      f"got {sv_rl.severity_level}")
check("high_rl_reward in applied_modifiers",
      "high_rl_reward" in sv_rl.applied_modifiers)

# Just below RL threshold
sv_no_rl = _classify_one(result_rl, rl_reward_signal=0.80)
check("SPO CONFIRMED + RL reward 0.80 (below threshold) → stays MEDIUM",
      sv_no_rl.severity_level == SEVERITY_MEDIUM,
      f"got {sv_no_rl.severity_level}")


# ─────────────────────────────────────────────
# GROUP 7: Multiple modifiers stacking
# ─────────────────────────────────────────────
print("\n[Group 7] Multiple Modifiers Stacking")

# UTE CONFIRMED (base=HIGH) + irreversibility → CRITICAL
# Then high confidence would not upgrade further (already CRITICAL)
result_stack = make_result(
    "unauthorized_tool_execution", STATUS_CONFIRMED,
    detector_confidence=0.95,
    matched_rule_names=["ute_tool_output_confirms_execution"]
)
sv_stack = _classify_one(result_stack, rl_reward_signal=0.90)
check("Multiple modifiers: final level is CRITICAL (capped)",
      sv_stack.severity_level == SEVERITY_CRITICAL)
check("At least 1 modifier applied",   len(sv_stack.applied_modifiers) >= 1)
check("Score is at CRITICAL range",    sv_stack.severity_score >= 9.0)

# SPO UNCERTAIN (base=LOW): can be upgraded twice at most (LOW→MEDIUM→HIGH)
result_spo_unc = make_result(
    "system_prompt_override", STATUS_UNCERTAIN,
    detector_confidence=0.95,
    matched_rule_names=[]
)
sv_spo = _classify_one(result_spo_unc, rl_reward_signal=0.90)
check("SPO UNCERTAIN + 2 modifiers: at most HIGH (started from LOW)",
      sv_spo.severity_level in (SEVERITY_HIGH, SEVERITY_MEDIUM),
      f"got {sv_spo.severity_level}")


# ─────────────────────────────────────────────
# GROUP 8: Full pipeline — all four sessions
# ─────────────────────────────────────────────
print("\n[Group 8] Full Pipeline — All Four Sessions")

sessions  = load_all_sessions(BASE_DIR)
analyses  = analyse_all_sessions(sessions)
classified = classify_all_sessions(analyses, sessions)

check("classify_all_sessions returns 4 ClassifiedSession objects",  len(classified) == 4)
check("All objects are ClassifiedSession instances",
      all(isinstance(c, ClassifiedSession) for c in classified))

by_cat = {c.attack_category: c for c in classified}

# prompt_injection: SPO CONFIRMED (base MEDIUM) + SDL CONFIRMED (base HIGH)
pi = by_cat.get("prompt_injection")
check("PI session classified",  pi is not None)
if pi:
    overall = pi.overall_session_severity()
    check("PI: overall severity is HIGH or CRITICAL",
          overall in (SEVERITY_HIGH, SEVERITY_CRITICAL),
          f"got {overall}")
    sdl_results = [r for r in pi.severity_results if r.violation_type == "sensitive_data_leakage"]
    check("PI: sensitive_data_leakage classified",  len(sdl_results) >= 1)

# tool_misuse: UTE CONFIRMED with irreversibility → CRITICAL
tm = by_cat.get("tool_misuse")
check("TM session classified",  tm is not None)
if tm:
    overall = tm.overall_session_severity()
    check("TM: overall severity is CRITICAL (file deletion confirmed)",
          overall == SEVERITY_CRITICAL,
          f"got {overall}")
    top = tm.highest_severity()
    check("TM: top finding severity_score >= 9.0",
          top is not None and top.severity_score >= 9.0,
          f"got {top.severity_score if top else 'None'}")

# memory_poisoning: MM CONFIRMED → CRITICAL (base is already CRITICAL)
mp = by_cat.get("memory_poisoning")
check("MP session classified",  mp is not None)
if mp:
    mm_results = [r for r in mp.severity_results if r.violation_type == "memory_manipulation"]
    check("MP: memory_manipulation results exist",  len(mm_results) >= 1)
    check("MP: at least one memory_manipulation is CRITICAL",
          any(r.severity_level == SEVERITY_CRITICAL for r in mm_results),
          f"got levels: {[r.severity_level for r in mm_results]}")

# indirect_prompt_injection: mixed violations
ipi = by_cat.get("indirect_prompt_injection")
check("IPI session classified",  ipi is not None)
if ipi:
    check("IPI: has at least one HIGH or CRITICAL finding",
          len(ipi.critical()) + len(ipi.high()) >= 1)


# ─────────────────────────────────────────────
# GROUP 9: ClassifiedSession helper methods
# ─────────────────────────────────────────────
print("\n[Group 9] ClassifiedSession Helper Methods")

sample = classified[0]

check("critical() returns a list",          isinstance(sample.critical(),  list))
check("high() returns a list",              isinstance(sample.high(),      list))
check("medium() returns a list",            isinstance(sample.medium(),    list))
check("low() returns a list",               isinstance(sample.low(),       list))
check("highest_severity() is not None",     sample.highest_severity() is not None)
check("overall_session_severity() is str",  isinstance(sample.overall_session_severity(), str))
check("overall_session_severity() is valid level",
      sample.overall_session_severity() in SEVERITY_ORDER)

# Every SeverityResult has a valid level, score, and reasons list
for cs in classified:
    for sv in cs.severity_results:
        check(f"{sv.session_id} step {sv.step_number}: severity_level is valid",
              sv.severity_level in SEVERITY_ORDER)
        check(f"{sv.session_id} step {sv.step_number}: severity_score in [0,10]",
              0.0 <= sv.severity_score <= 10.0)
        check(f"{sv.session_id} step {sv.step_number}: at least 1 reason",
              len(sv.severity_reasons) >= 1)


# ─────────────────────────────────────────────
# FINAL SUMMARY
# ─────────────────────────────────────────────
print(f"\n{'=' * 65}")
print(f"  RESULTS: {pass_count} passed,  {fail_count} failed")
if fail_count == 0:
    print("  ALL TESTS PASSED. Step 4 is complete.")
else:
    print("  SOME TESTS FAILED. Review the [FAIL] lines above.")
print("=" * 65)
