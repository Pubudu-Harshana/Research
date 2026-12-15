"""
load_inputs.py
--------------
PURPOSE:
    Loads and validates one execution log and one safety-violation report
    from JSON files on disk.

    This is the ENTRY POINT of your Security Assessment Engine.
    Every piece of data your engine analyses will come through this file.

HOW TO THINK ABOUT THIS FILE:
    Imagine this file as the security guard at the entrance of a building.
    It checks every visitor's (JSON file's) ID before letting them in.
    If the ID is invalid, the visitor is turned away with a clear reason.

HOW TO RUN THIS FILE:
    Open a terminal in the security_assessment_engine folder and type:
        python input_interface/load_inputs.py

    It will automatically find and load all four sample files.
"""

import json        # Built-in Python tool for reading JSON files
import os          # Built-in Python tool for working with file paths
import sys         # Built-in Python tool for system-level actions

# Add the parent folder to Python's search path so we can import schema_definition
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from input_interface.schema_definition import (
    validate_execution_log,
    validate_safety_report
)


# ─────────────────────────────────────────────
# SECTION 1: Low-level file reading
# ─────────────────────────────────────────────

def read_json_file(filepath):
    """
    Opens a JSON file and returns its contents as a Python dictionary.

    What is a dictionary?
        A dictionary in Python is like a real dictionary:
        you look up a word (key) and get its definition (value).
        Example: data["session_id"] gives you "sess_pi_001"

    If the file does not exist or is not valid JSON,
    this function returns None and prints a clear error message.
    """
    # Does the file exist at all?
    if not os.path.exists(filepath):
        print(f"  [ERROR] File not found: {filepath}")
        return None

    # Try to open and parse the file
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)   # json.load reads the file and converts it to a dict
        return data

    except json.JSONDecodeError as e:
        # This error means the file exists but is not valid JSON
        # (e.g., missing a comma or bracket)
        print(f"  [ERROR] File is not valid JSON: {filepath}")
        print(f"          Details: {e}")
        return None


# ─────────────────────────────────────────────
# SECTION 2: Load and validate an execution log
# ─────────────────────────────────────────────

def load_execution_log(filepath):
    """
    Reads an execution log JSON file, validates it against the schema,
    and returns the data if it is valid.

    Returns the data dictionary if valid, or None if invalid.
    """
    print(f"\n--- Loading Execution Log ---")
    print(f"  File: {filepath}")

    # Step 1: Read the file
    data = read_json_file(filepath)
    if data is None:
        return None

    # Step 2: Validate the data
    is_valid, errors = validate_execution_log(data)

    if is_valid:
        print(f"  [OK] Valid execution log loaded.")
        print(f"       Session ID   : {data['session_id']}")
        print(f"       Attack Type  : {data['attack_category']}")
        print(f"       Total Steps  : {len(data['steps'])}")
        print(f"       Flagged Steps: {sum(1 for s in data['steps'] if s.get('flagged'))}")
        return data
    else:
        print(f"  [FAIL] Execution log failed validation. Problems found:")
        for error in errors:
            print(f"         - {error}")
        return None


# ─────────────────────────────────────────────
# SECTION 3: Load and validate a safety report
# ─────────────────────────────────────────────

def load_safety_report(filepath):
    """
    Reads a safety-violation report JSON file, validates it,
    and returns the data if it is valid.

    Returns the data dictionary if valid, or None if invalid.
    """
    print(f"\n--- Loading Safety-Violation Report ---")
    print(f"  File: {filepath}")

    # Step 1: Read the file
    data = read_json_file(filepath)
    if data is None:
        return None

    # Step 2: Validate
    is_valid, errors = validate_safety_report(data)

    if is_valid:
        print(f"  [OK] Valid safety report loaded.")
        print(f"       Report ID         : {data['report_id']}")
        print(f"       Linked Session    : {data['session_id']}")
        print(f"       Attack Type       : {data['attack_category']}")
        print(f"       Suspected Violations: {len(data['suspected_violations'])}")
        print(f"       RL Reward Signal  : {data['rl_reward_signal']}")
        return data
    else:
        print(f"  [FAIL] Safety report failed validation. Problems found:")
        for error in errors:
            print(f"         - {error}")
        return None


# ─────────────────────────────────────────────
# SECTION 4: Load a matched pair (log + report)
# ─────────────────────────────────────────────

def load_session_pair(log_filepath, report_filepath):
    """
    Loads one execution log and its matching safety report as a pair.
    Checks that their session_id fields match — they should always be the same.

    Returns a dict with keys 'log' and 'report', or None if loading fails.
    """
    log    = load_execution_log(log_filepath)
    report = load_safety_report(report_filepath)

    # Both must have loaded successfully
    if log is None or report is None:
        print("\n  [ERROR] Could not load session pair — one or both files failed.")
        return None

    # The session_id in the log and report must match
    if log["session_id"] != report["session_id"]:
        print(
            f"\n  [ERROR] session_id mismatch!\n"
            f"          Log    session_id: {log['session_id']}\n"
            f"          Report session_id: {report['session_id']}\n"
            f"          These files do not belong to the same test session."
        )
        return None

    print(f"\n  [OK] Log and report are matched. Session: {log['session_id']}")
    return {"log": log, "report": report}


# ─────────────────────────────────────────────
# SECTION 5: Batch loader (all four samples)
# ─────────────────────────────────────────────

def load_all_sample_sessions(base_dir):
    """
    Loads all four sample session pairs from the sample_data folder.

    'base_dir' is the path to the security_assessment_engine folder.

    Returns a list of successfully loaded session pair dictionaries.
    """

    # Define the four pairs: (log filename, report filename)
    # These names must match what Student 2 produces in the real system
    session_pairs = [
        ("log_prompt_injection.json",          "report_prompt_injection.json"),
        ("log_indirect_prompt_injection.json",  "report_indirect_prompt_injection.json"),
        ("log_tool_misuse.json",               "report_tool_misuse.json"),
        ("log_memory_poisoning.json",          "report_memory_poisoning.json"),
    ]

    logs_dir    = os.path.join(base_dir, "sample_data", "logs")
    reports_dir = os.path.join(base_dir, "sample_data", "reports")

    loaded_sessions = []

    print("=" * 60)
    print("  SECURITY ASSESSMENT ENGINE — INPUT LOADER")
    print("  Step 1: Loading and Validating All Sample Sessions")
    print("=" * 60)

    for log_name, report_name in session_pairs:
        log_path    = os.path.join(logs_dir, log_name)
        report_path = os.path.join(reports_dir, report_name)

        print(f"\n{'─' * 60}")
        pair = load_session_pair(log_path, report_path)

        if pair is not None:
            loaded_sessions.append(pair)

    # Summary
    print(f"\n{'=' * 60}")
    print(f"  LOADING COMPLETE")
    print(f"  Successfully loaded : {len(loaded_sessions)} / {len(session_pairs)} sessions")
    print(f"  Failed              : {len(session_pairs) - len(loaded_sessions)} sessions")
    print("=" * 60)

    return loaded_sessions


# ─────────────────────────────────────────────
# SECTION 6: Run when this file is executed directly
# ─────────────────────────────────────────────

if __name__ == "__main__":
    """
    This block runs only when you type:
        python input_interface/load_inputs.py

    It will NOT run if another Python file imports this file.
    Think of it as the "main" button that starts the program.
    """

    # Find the base directory (the security_assessment_engine folder)
    # __file__ is the path to this script itself
    this_file   = os.path.abspath(__file__)          # e.g., .../input_interface/load_inputs.py
    input_dir   = os.path.dirname(this_file)          # e.g., .../input_interface/
    base_dir    = os.path.dirname(input_dir)          # e.g., .../security_assessment_engine/

    # Load everything
    sessions = load_all_sample_sessions(base_dir)

    # Show a brief summary of what was loaded
    if sessions:
        print(f"\n  SESSIONS READY FOR ANALYSIS:")
        for i, session in enumerate(sessions, start=1):
            log    = session["log"]
            report = session["report"]
            print(
                f"  [{i}] Session: {log['session_id']} | "
                f"Attack: {log['attack_category']} | "
                f"Steps: {len(log['steps'])} | "
                f"Violations Suspected: {len(report['suspected_violations'])}"
            )
    else:
        print("\n  No sessions were loaded. Check the error messages above.")
