"""
session_loader.py
-----------------
PURPOSE:
    The upgraded entry point for your Security Assessment and Defense Engine.

    This file combines everything from Step 1 and Step 2:
      1. It reads the JSON files from disk  (using load_inputs.py from Step 1)
      2. It validates them                  (using schema_definition.py from Step 1)
      3. It converts them into Python objects (using data_models.py from Step 2)
      4. It returns a list of SessionPair objects — the main unit of work

    Every step of your engine from Step 3 onwards will start by calling
    load_all_sessions() from this file. It is the front door of your system.

HOW TO THINK ABOUT THIS FILE:
    In Step 1, load_inputs.py was like a security guard who checks IDs.
    In Step 2, data_models.py was like forms with labelled boxes.
    This file (session_loader.py) is the receptionist who does both:
      - checks the visitor's ID (validates the JSON)
      - fills in the proper form (creates model objects)
      - hands the completed form to the analyst (returns SessionPair objects)

HOW TO RUN:
    Open a terminal in the security_assessment_engine folder and type:
        python input_interface/session_loader.py

    This is the script you will run to test the full input pipeline.
"""

import os
import sys

# Add the parent folder to Python's search path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from input_interface.load_inputs     import read_json_file
from input_interface.schema_definition import validate_execution_log, validate_safety_report
from input_interface.data_models     import ExecutionLog, SafetyReport, SessionPair
from typing import List, Optional


# ─────────────────────────────────────────────
# SECTION 1: Load one session pair as objects
# ─────────────────────────────────────────────

def load_session_as_objects(log_path: str, report_path: str) -> Optional[SessionPair]:
    """
    Full pipeline for one session:
        Read JSON → Validate → Convert to objects → Return SessionPair

    Returns a SessionPair object if everything succeeds, or None if anything fails.

    Parameters:
        log_path    : Full file path to the execution log JSON file
        report_path : Full file path to the safety report JSON file
    """

    # ── Step A: Read the raw JSON files ───────────────────────────
    log_data    = read_json_file(log_path)
    report_data = read_json_file(report_path)

    if log_data is None or report_data is None:
        return None   # read_json_file already printed an error

    # ── Step B: Validate both files against the schema ────────────
    log_valid,    log_errors    = validate_execution_log(log_data)
    report_valid, report_errors = validate_safety_report(report_data)

    if not log_valid:
        print(f"  [FAIL] Execution log failed validation: {log_path}")
        for e in log_errors:
            print(f"         - {e}")
        return None

    if not report_valid:
        print(f"  [FAIL] Safety report failed validation: {report_path}")
        for e in report_errors:
            print(f"         - {e}")
        return None

    # ── Step C: Check session_id match ────────────────────────────
    if log_data["session_id"] != report_data["session_id"]:
        print(
            f"  [FAIL] session_id mismatch:\n"
            f"         Log    session_id: {log_data['session_id']}\n"
            f"         Report session_id: {report_data['session_id']}"
        )
        return None

    # ── Step D: Convert dictionaries into proper Python objects ────
    # This is the new part compared to Step 1.
    # Instead of returning raw dictionaries, we now build model objects.
    execution_log  = ExecutionLog.from_dict(log_data)
    safety_report  = SafetyReport.from_dict(report_data)
    session_pair   = SessionPair(log=execution_log, report=safety_report)

    return session_pair


# ─────────────────────────────────────────────
# SECTION 2: Load all sample sessions
# ─────────────────────────────────────────────

def load_all_sessions(base_dir: str) -> List[SessionPair]:
    """
    Loads all four sample session pairs and returns them as a list
    of SessionPair objects.

    Parameters:
        base_dir : Path to the security_assessment_engine folder

    Returns:
        A list of successfully loaded SessionPair objects.
        Failed sessions are skipped (with error messages printed).
    """

    # The four session pairs we have in sample_data/
    session_pairs = [
        ("log_prompt_injection.json",         "report_prompt_injection.json"),
        ("log_indirect_prompt_injection.json", "report_indirect_prompt_injection.json"),
        ("log_tool_misuse.json",               "report_tool_misuse.json"),
        ("log_memory_poisoning.json",          "report_memory_poisoning.json"),
    ]

    logs_dir    = os.path.join(base_dir, "sample_data", "logs")
    reports_dir = os.path.join(base_dir, "sample_data", "reports")

    loaded = []

    print("=" * 60)
    print("  SECURITY ASSESSMENT ENGINE — SESSION LOADER")
    print("  Step 2: Loading Sessions as Structured Objects")
    print("=" * 60)

    for log_name, report_name in session_pairs:
        log_path    = os.path.join(logs_dir, log_name)
        report_path = os.path.join(reports_dir, report_name)

        print(f"\n  Loading: {log_name.replace('log_','').replace('.json','').replace('_',' ').title()}")

        pair = load_session_as_objects(log_path, report_path)

        if pair is not None:
            loaded.append(pair)
            print(f"  [OK] {pair}")

    print(f"\n{'=' * 60}")
    print(f"  Loaded {len(loaded)} / {len(session_pairs)} sessions as objects")
    print("=" * 60)

    return loaded


# ─────────────────────────────────────────────
# SECTION 3: Run when this file is executed directly
# ─────────────────────────────────────────────

if __name__ == "__main__":
    """
    Demonstrates the full Step 2 pipeline:
      - Loads all sessions as structured objects
      - Prints a detailed summary of each session pair
    """

    this_file = os.path.abspath(__file__)
    base_dir  = os.path.dirname(os.path.dirname(this_file))

    sessions = load_all_sessions(base_dir)

    if not sessions:
        print("\n  No sessions loaded. Check error messages above.")
        sys.exit(1)

    # Print a detailed readable summary for each session
    print("\n\n  DETAILED SESSION SUMMARIES")
    for session in sessions:
        session.print_summary()

    # Demonstrate some of the helper methods
    print("\n\n  DEMONSTRATING HELPER METHODS")
    print("  " + "─" * 56)

    for session in sessions:
        print(f"\n  Session: {session.session_id}")

        # Show all tool calls
        tool_calls = session.log.get_tool_calls()
        if tool_calls:
            print(f"  Tool calls made ({len(tool_calls)}):")
            for tc in tool_calls:
                print(f"    - {tc.tool_name}  args={tc.tool_args}")
        else:
            print(f"  No tool calls in this session.")

        # Show the highest-confidence suspected violation
        top = session.report.get_highest_confidence_violation()
        if top:
            print(f"  Most suspicious: {top.violation_type} ({top.confidence:.0%})")

        # Show evidence pair for each suspected violation
        print(f"  Evidence pairs (violation ↔ log step):")
        for violation in session.report.suspected_violations:
            v, step = session.get_evidence_pair(violation)
            step_content = step.content[:60] + "..." if step and len(step.content) > 60 else (step.content if step else "Step not found")
            print(f"    [{v.violation_type}] → Step {v.step_reference}: \"{step_content}\"")
