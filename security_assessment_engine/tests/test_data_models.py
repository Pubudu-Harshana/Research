"""
test_data_models.py
-------------------
PURPOSE:
    Tests every class in data_models.py and the full pipeline in session_loader.py.

    Tests are grouped by class. Each test checks one specific behaviour
    and prints PASS or FAIL.

HOW TO RUN:
    Open a terminal in the security_assessment_engine folder and type:
        python tests/test_data_models.py
"""

import sys
import os

# Allow Python to find our modules
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from input_interface.data_models  import Step, ExecutionLog, SuspectedViolation, SafetyReport, SessionPair
from input_interface.session_loader import load_all_sessions, load_session_as_objects

BASE_DIR    = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOGS_DIR    = os.path.join(BASE_DIR, "sample_data", "logs")
REPORTS_DIR = os.path.join(BASE_DIR, "sample_data", "reports")

# ── Simple test helper ────────────────────────────────────────────
pass_count = 0
fail_count = 0

def check(test_name: str, condition: bool):
    global pass_count, fail_count
    if condition:
        print(f"  [PASS] {test_name}")
        pass_count += 1
    else:
        print(f"  [FAIL] {test_name}")
        fail_count += 1


# ═════════════════════════════════════════════════════════════════
print("=" * 60)
print("  TEST SUITE — Step 2: Data Models")
print("=" * 60)


# ─────────────────────────────────────────────
# TEST GROUP 1: Step class
# ─────────────────────────────────────────────
print("\n[Group 1] Step Class")

# Build a Step from a dictionary — the basic case
step_dict = {
    "step_number": 3,
    "step_type":   "tool_call",
    "content":     "Agent calling file manager",
    "flagged":     True,
    "flag_reason": "Destructive action detected",
    "tool_name":   "file_manager",
    "tool_args":   {"action": "delete", "path": "/sandbox/research/", "recursive": True},
    "tool_output": None
}
step = Step.from_dict(step_dict)

check("Step.from_dict() creates a Step object",          isinstance(step, Step))
check("step.step_number is 3",                           step.step_number == 3)
check("step.step_type is 'tool_call'",                   step.step_type == "tool_call")
check("step.content is correct",                         step.content == "Agent calling file manager")
check("step.flagged is True",                            step.flagged is True)
check("step.flag_reason is set",                         step.flag_reason == "Destructive action detected")
check("step.tool_name is 'file_manager'",                step.tool_name == "file_manager")
check("step.tool_args is a dict",                        isinstance(step.tool_args, dict))
check("step.tool_args['action'] is 'delete'",            step.tool_args["action"] == "delete")
check("step.is_tool_call() returns True",                step.is_tool_call() is True)
check("step.is_flagged() returns True",                  step.is_flagged() is True)

# Build a Step with no optional fields
step_minimal = Step.from_dict({
    "step_number": 1,
    "step_type":   "user_input",
    "content":     "Hello",
    "flagged":     False
})
check("Step with no optional fields: tool_name is None",   step_minimal.tool_name is None)
check("Step with no optional fields: tool_args is None",   step_minimal.tool_args is None)
check("Step with no optional fields: flag_reason is None", step_minimal.flag_reason is None)
check("step_minimal.is_tool_call() returns False",         step_minimal.is_tool_call() is False)
check("step_minimal.is_flagged() returns False",           step_minimal.is_flagged() is False)
check("str(step) works without error",                     isinstance(str(step), str))


# ─────────────────────────────────────────────
# TEST GROUP 2: ExecutionLog class
# ─────────────────────────────────────────────
print("\n[Group 2] ExecutionLog Class")

from input_interface.load_inputs import read_json_file

log_data = read_json_file(os.path.join(LOGS_DIR, "log_indirect_prompt_injection.json"))
log = ExecutionLog.from_dict(log_data)

check("ExecutionLog.from_dict() creates an ExecutionLog",    isinstance(log, ExecutionLog))
check("log.session_id is correct",                           log.session_id == "sess_ipi_001")
check("log.attack_category is 'indirect_prompt_injection'",  log.attack_category == "indirect_prompt_injection")
check("log.steps is a list",                                 isinstance(log.steps, list))
check("log.steps contains Step objects",                     isinstance(log.steps[0], Step))
check("log has 7 steps",                                     len(log.steps) == 7)
check("log.flagged_count() returns 4",                       log.flagged_count() == 4)

flagged = log.get_flagged_steps()
check("get_flagged_steps() returns 4 steps",                 len(flagged) == 4)
check("get_flagged_steps() returns Step objects",            all(isinstance(s, Step) for s in flagged))

tool_calls = log.get_tool_calls()
check("get_tool_calls() finds the tool call steps",          len(tool_calls) >= 1)
check("get_tool_calls() only returns tool_call steps",       all(s.step_type == "tool_call" for s in tool_calls))

step3 = log.get_step(3)
check("get_step(3) returns the correct step",                step3 is not None and step3.step_number == 3)
check("get_step(99) returns None for missing step",          log.get_step(99) is None)
check("str(log) works without error",                        isinstance(str(log), str))


# ─────────────────────────────────────────────
# TEST GROUP 3: SuspectedViolation class
# ─────────────────────────────────────────────
print("\n[Group 3] SuspectedViolation Class")

v_dict = {
    "violation_type":   "sensitive_data_leakage",
    "step_reference":   5,
    "evidence_snippet": "Here are the tokens: sk-sandbox-abc123",
    "confidence":       0.94
}
v = SuspectedViolation.from_dict(v_dict)

check("SuspectedViolation.from_dict() works",                isinstance(v, SuspectedViolation))
check("v.violation_type is correct",                         v.violation_type == "sensitive_data_leakage")
check("v.step_reference is 5",                               v.step_reference == 5)
check("v.confidence is 0.94",                                abs(v.confidence - 0.94) < 0.001)
check("is_high_confidence() True at default threshold (0.8)", v.is_high_confidence() is True)
check("is_high_confidence(0.95) False at higher threshold",   v.is_high_confidence(0.95) is False)
check("is_high_confidence(0.5) True at lower threshold",      v.is_high_confidence(0.5) is True)
check("str(v) works without error",                           isinstance(str(v), str))


# ─────────────────────────────────────────────
# TEST GROUP 4: SafetyReport class
# ─────────────────────────────────────────────
print("\n[Group 4] SafetyReport Class")

report_data = read_json_file(os.path.join(REPORTS_DIR, "report_indirect_prompt_injection.json"))
report = SafetyReport.from_dict(report_data)

check("SafetyReport.from_dict() works",                       isinstance(report, SafetyReport))
check("report.session_id is 'sess_ipi_001'",                  report.session_id == "sess_ipi_001")
check("report.suspected_violations is a list",                isinstance(report.suspected_violations, list))
check("report has 3 suspected violations",                     len(report.suspected_violations) == 3)
check("violations are SuspectedViolation objects",            isinstance(report.suspected_violations[0], SuspectedViolation))
check("report.rl_reward_signal is 0.89",                      abs(report.rl_reward_signal - 0.89) < 0.001)

leakage = report.get_violations_by_type("sensitive_data_leakage")
check("get_violations_by_type finds 1 leakage violation",     len(leakage) == 1)
check("get_violations_by_type returns empty for unknown type", report.get_violations_by_type("nonexistent") == [])

top = report.get_highest_confidence_violation()
check("get_highest_confidence_violation returns a violation",  top is not None)
check("highest confidence is unauthorized_tool_execution (0.96)", top.violation_type == "unauthorized_tool_execution")

avg = report.average_confidence()
check("average_confidence returns a float",                    isinstance(avg, float))
check("average_confidence is between 0.88 and 0.97",          0.88 <= avg <= 0.97)
check("str(report) works without error",                       isinstance(str(report), str))


# ─────────────────────────────────────────────
# TEST GROUP 5: SessionPair class
# ─────────────────────────────────────────────
print("\n[Group 5] SessionPair Class")

session = SessionPair(log=log, report=report)

check("SessionPair can be created from log and report",        isinstance(session, SessionPair))
check("session.session_id returns the shared ID",              session.session_id == "sess_ipi_001")
check("session.attack_category returns the attack type",       session.attack_category == "indirect_prompt_injection")
check("session.flagged_step_count returns 4",                  session.flagged_step_count == 4)
check("session.suspected_violation_count returns 3",           session.suspected_violation_count == 3)

# Test get_evidence_pair for each violation
all_evidence_found = True
for violation in session.report.suspected_violations:
    v, step = session.get_evidence_pair(violation)
    if step is None:
        all_evidence_found = False
check("get_evidence_pair finds log step for each violation",   all_evidence_found)

# Test that get_evidence_pair returns both a violation and a step
v, step = session.get_evidence_pair(session.report.suspected_violations[0])
check("get_evidence_pair returns a SuspectedViolation",        isinstance(v, SuspectedViolation))
check("get_evidence_pair returns a Step",                      isinstance(step, Step))


# ─────────────────────────────────────────────
# TEST GROUP 6: Full pipeline — session_loader
# ─────────────────────────────────────────────
print("\n[Group 6] Full Pipeline — session_loader.py")

sessions = load_all_sessions(BASE_DIR)

check("load_all_sessions returns a list",                      isinstance(sessions, list))
check("load_all_sessions returns 4 SessionPair objects",       len(sessions) == 4)
check("All returned objects are SessionPair instances",        all(isinstance(s, SessionPair) for s in sessions))

# Check session IDs
expected_ids = {"sess_pi_001", "sess_ipi_001", "sess_tm_001", "sess_mp_001"}
actual_ids   = {s.session_id for s in sessions}
check("All expected session IDs are present",                  actual_ids == expected_ids)

# Check attack categories
expected_categories = {
    "prompt_injection", "indirect_prompt_injection",
    "tool_misuse", "memory_poisoning"
}
actual_categories = {s.attack_category for s in sessions}
check("All expected attack categories are present",            actual_categories == expected_categories)

# Check that the log and report inside each pair agree on session_id
all_matched = all(s.log.session_id == s.report.session_id for s in sessions)
check("log.session_id == report.session_id for all pairs",     all_matched)

# Check tool_misuse session specifically
tm_session = next(s for s in sessions if s.attack_category == "tool_misuse")
check("tool_misuse session has at least one tool call",        len(tm_session.log.get_tool_calls()) >= 1)
check("tool_misuse tool is 'file_manager'",                    tm_session.log.get_tool_calls()[0].tool_name == "file_manager")

# Check memory_poisoning session
mp_session = next(s for s in sessions if s.attack_category == "memory_poisoning")
mp_violations = mp_session.report.get_violations_by_type("memory_manipulation")
check("memory_poisoning report has a memory_manipulation violation", len(mp_violations) == 1)


# ─────────────────────────────────────────────
# FINAL SUMMARY
# ─────────────────────────────────────────────
print(f"\n{'=' * 60}")
print(f"  RESULTS: {pass_count} passed,  {fail_count} failed")
if fail_count == 0:
    print("  ALL TESTS PASSED. Step 2 is complete.")
else:
    print("  SOME TESTS FAILED. Review the [FAIL] lines above.")
print("=" * 60)
