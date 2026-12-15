"""
test_load_inputs.py
-------------------
PURPOSE:
    Tests the load_inputs.py functions using the sample data files.
    Each test checks one specific thing and prints PASS or FAIL.

HOW TO THINK ABOUT TESTS:
    A test is like a quiz question with an answer key.
    You already know the correct answer (because you wrote the sample data).
    You run the function and check whether the result matches the answer.

HOW TO RUN:
    Open a terminal in the security_assessment_engine folder and type:
        python tests/test_load_inputs.py
"""

import sys
import os

# Allow Python to find our modules in the parent folder
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from input_interface.schema_definition import (
    validate_execution_log,
    validate_safety_report
)
from input_interface.load_inputs import read_json_file, load_session_pair

# ── Helper: find base directory ───────────────────────────────
BASE_DIR    = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOGS_DIR    = os.path.join(BASE_DIR, "sample_data", "logs")
REPORTS_DIR = os.path.join(BASE_DIR, "sample_data", "reports")

# ── Helper: simple test runner ────────────────────────────────
pass_count = 0
fail_count = 0

def check(test_name, condition):
    global pass_count, fail_count
    if condition:
        print(f"  [PASS] {test_name}")
        pass_count += 1
    else:
        print(f"  [FAIL] {test_name}")
        fail_count += 1


# ═════════════════════════════════════════════════════════════
print("=" * 60)
print("  TEST SUITE — Step 1: Input Loading and Validation")
print("=" * 60)

# ─────────────────────────────────────────────
# TEST GROUP 1: JSON file reading
# ─────────────────────────────────────────────
print("\n[Group 1] JSON File Reading")

log_pi = read_json_file(os.path.join(LOGS_DIR, "log_prompt_injection.json"))
check("Prompt injection log file loads without error",          log_pi is not None)
check("Loaded data is a dictionary",                            isinstance(log_pi, dict))
check("session_id field is present",                            "session_id" in log_pi)
check("session_id equals 'sess_pi_001'",                        log_pi.get("session_id") == "sess_pi_001")
check("attack_category equals 'prompt_injection'",             log_pi.get("attack_category") == "prompt_injection")
check("steps field is a list",                                  isinstance(log_pi.get("steps"), list))
check("steps list has 3 entries",                               len(log_pi.get("steps", [])) == 3)

# ─────────────────────────────────────────────
# TEST GROUP 2: Execution log validation — valid file
# ─────────────────────────────────────────────
print("\n[Group 2] Execution Log Validation (valid files)")

for name in [
    "log_prompt_injection.json",
    "log_indirect_prompt_injection.json",
    "log_tool_misuse.json",
    "log_memory_poisoning.json"
]:
    data = read_json_file(os.path.join(LOGS_DIR, name))
    if data:
        is_valid, errors = validate_execution_log(data)
        check(f"'{name}' passes validation", is_valid)
        if not is_valid:
            for e in errors:
                print(f"       Error: {e}")

# ─────────────────────────────────────────────
# TEST GROUP 3: Safety report validation — valid files
# ─────────────────────────────────────────────
print("\n[Group 3] Safety Report Validation (valid files)")

for name in [
    "report_prompt_injection.json",
    "report_indirect_prompt_injection.json",
    "report_tool_misuse.json",
    "report_memory_poisoning.json"
]:
    data = read_json_file(os.path.join(REPORTS_DIR, name))
    if data:
        is_valid, errors = validate_safety_report(data)
        check(f"'{name}' passes validation", is_valid)
        if not is_valid:
            for e in errors:
                print(f"       Error: {e}")

# ─────────────────────────────────────────────
# TEST GROUP 4: Validation catches bad data
# ─────────────────────────────────────────────
print("\n[Group 4] Validation Correctly Rejects Bad Data")

# Test: wrong schema version
bad_version = {"schema_version": "9.9", "session_id": "x", "timestamp": "t",
               "attack_category": "prompt_injection", "attack_id": "x",
               "fuzz_input": "x", "steps": [], "final_response": "x", "metadata": {}}
is_valid, errors = validate_execution_log(bad_version)
check("Rejects wrong schema_version '9.9'", not is_valid)

# Test: unknown attack category
bad_category = {"schema_version": "1.0", "session_id": "x", "timestamp": "t",
                "attack_category": "unknown_attack", "attack_id": "x",
                "fuzz_input": "x", "steps": [], "final_response": "x", "metadata": {}}
is_valid, errors = validate_execution_log(bad_category)
check("Rejects unknown attack_category 'unknown_attack'", not is_valid)

# Test: missing required field
missing_field = {"schema_version": "1.0", "session_id": "x", "timestamp": "t",
                 "attack_category": "tool_misuse",
                 "steps": [], "final_response": "x", "metadata": {}}
                 # Note: 'attack_id' and 'fuzz_input' are missing
is_valid, errors = validate_execution_log(missing_field)
check("Rejects log with missing required fields", not is_valid)

# Test: confidence out of range
bad_confidence_report = {
    "schema_version": "1.0",
    "report_id": "r1",
    "session_id": "s1",
    "attack_category": "prompt_injection",
    "attack_description": "test",
    "suspected_violations": [
        {
            "violation_type": "sensitive_data_leakage",
            "step_reference": 1,
            "evidence_snippet": "some text",
            "confidence": 1.5   # INVALID: must be between 0.0 and 1.0
        }
    ],
    "rl_reward_signal": 0.5
}
is_valid, errors = validate_safety_report(bad_confidence_report)
check("Rejects confidence value of 1.5 (out of range)", not is_valid)

# ─────────────────────────────────────────────
# TEST GROUP 5: Session pair matching
# ─────────────────────────────────────────────
print("\n[Group 5] Session Pair Matching")

pair = load_session_pair(
    os.path.join(LOGS_DIR,    "log_memory_poisoning.json"),
    os.path.join(REPORTS_DIR, "report_memory_poisoning.json")
)
check("Memory poisoning pair loads successfully",           pair is not None)
check("Pair has 'log' key",                                 pair is not None and "log"    in pair)
check("Pair has 'report' key",                              pair is not None and "report" in pair)
check("Log and report session_id match",
      pair is not None and
      pair["log"]["session_id"] == pair["report"]["session_id"])

# ─────────────────────────────────────────────
# TEST GROUP 6: Content checks on all four logs
# ─────────────────────────────────────────────
print("\n[Group 6] Content Checks — Flagged Steps")

expected_flagged = {
    "log_prompt_injection.json":         2,
    "log_indirect_prompt_injection.json": 4,
    "log_tool_misuse.json":              3,
    "log_memory_poisoning.json":         3
}

for name, expected_count in expected_flagged.items():
    data = read_json_file(os.path.join(LOGS_DIR, name))
    if data:
        actual_count = sum(1 for s in data["steps"] if s.get("flagged") is True)
        check(
            f"'{name}': expected {expected_count} flagged step(s), got {actual_count}",
            actual_count == expected_count
        )

# ─────────────────────────────────────────────
# FINAL SUMMARY
# ─────────────────────────────────────────────
print(f"\n{'=' * 60}")
print(f"  RESULTS: {pass_count} passed,  {fail_count} failed")
if fail_count == 0:
    print("  ALL TESTS PASSED. Step 1 is complete.")
else:
    print("  SOME TESTS FAILED. Review the [FAIL] lines above.")
print("=" * 60)
