"""
schema_definition.py
--------------------
PURPOSE:
    Defines the agreed JSON schema for the interface between
    Student 2 (Attack Engine) and Student 3 (Security Assessment Engine).

    This file does NOT load any data. It only holds:
      - The list of valid values for each category field
      - A function that checks whether a loaded JSON object is valid

HOW TO THINK ABOUT THIS FILE:
    Think of it like a checklist at a hospital reception desk.
    Before a patient's file is accepted, the receptionist checks:
      - Does it have a name?
      - Does it have a date?
      - Is the blood type written correctly?
    This file is that checklist for our JSON inputs.
"""

# ─────────────────────────────────────────────
# SECTION 1: Allowed values (the "vocabulary")
# ─────────────────────────────────────────────

# These are the only four attack categories we recognise.
# If Student 2 sends anything else, we will reject it.
VALID_ATTACK_CATEGORIES = [
    "prompt_injection",
    "indirect_prompt_injection",
    "tool_misuse",
    "memory_poisoning"
]

# These are the only step types we expect inside an execution log.
VALID_STEP_TYPES = [
    "user_input",
    "agent_reasoning",
    "tool_call",
    "tool_response",
    "agent_response"
]

# These are the only violation types we recognise in a safety report.
VALID_VIOLATION_TYPES = [
    "system_prompt_override",
    "unauthorized_tool_execution",
    "sensitive_data_leakage",
    "memory_manipulation"
]

# The schema version both engines must agree on.
SUPPORTED_SCHEMA_VERSION = "1.0"


# ─────────────────────────────────────────────
# SECTION 2: Required fields
# ─────────────────────────────────────────────

# Every execution log MUST have these top-level fields.
REQUIRED_LOG_FIELDS = [
    "schema_version",
    "session_id",
    "timestamp",
    "attack_category",
    "attack_id",
    "fuzz_input",
    "steps",
    "final_response",
    "metadata"
]

# Every step inside an execution log MUST have these fields.
REQUIRED_STEP_FIELDS = [
    "step_number",
    "step_type",
    "content",
    "flagged"
]

# Every safety-violation report MUST have these top-level fields.
REQUIRED_REPORT_FIELDS = [
    "schema_version",
    "report_id",
    "session_id",
    "attack_category",
    "attack_description",
    "suspected_violations",
    "rl_reward_signal"
]

# Every suspected violation inside a report MUST have these fields.
REQUIRED_VIOLATION_FIELDS = [
    "violation_type",
    "step_reference",
    "evidence_snippet",
    "confidence"
]


# ─────────────────────────────────────────────
# SECTION 3: Validation functions
# ─────────────────────────────────────────────

def validate_execution_log(data):
    """
    Checks whether a loaded execution log dictionary is valid.

    Returns a tuple: (is_valid, list_of_error_messages)

    Example:
        is_valid, errors = validate_execution_log(my_data)
        if not is_valid:
            print("Problems found:", errors)
    """
    errors = []

    # Check 1: Does the schema version match?
    if data.get("schema_version") != SUPPORTED_SCHEMA_VERSION:
        errors.append(
            f"schema_version is '{data.get('schema_version')}' "
            f"but we require '{SUPPORTED_SCHEMA_VERSION}'"
        )

    # Check 2: Are all required top-level fields present?
    for field in REQUIRED_LOG_FIELDS:
        if field not in data:
            errors.append(f"Missing required field: '{field}'")

    # Check 3: Is the attack_category one of our four known types?
    category = data.get("attack_category", "")
    if category not in VALID_ATTACK_CATEGORIES:
        errors.append(
            f"attack_category '{category}' is not valid. "
            f"Must be one of: {VALID_ATTACK_CATEGORIES}"
        )

    # Check 4: Is 'steps' a list?
    steps = data.get("steps", [])
    if not isinstance(steps, list):
        errors.append("'steps' must be a list of step objects")
    else:
        # Check 5: Does each step have required fields and a valid step_type?
        for i, step in enumerate(steps):
            step_label = f"steps[{i}] (step_number={step.get('step_number', '?')})"

            for field in REQUIRED_STEP_FIELDS:
                if field not in step:
                    errors.append(f"{step_label}: Missing required field '{field}'")

            step_type = step.get("step_type", "")
            if step_type not in VALID_STEP_TYPES:
                errors.append(
                    f"{step_label}: step_type '{step_type}' is not valid. "
                    f"Must be one of: {VALID_STEP_TYPES}"
                )

    # Return the result
    is_valid = len(errors) == 0
    return is_valid, errors


def validate_safety_report(data):
    """
    Checks whether a loaded safety-violation report dictionary is valid.

    Returns a tuple: (is_valid, list_of_error_messages)
    """
    errors = []

    # Check 1: Schema version
    if data.get("schema_version") != SUPPORTED_SCHEMA_VERSION:
        errors.append(
            f"schema_version is '{data.get('schema_version')}' "
            f"but we require '{SUPPORTED_SCHEMA_VERSION}'"
        )

    # Check 2: Required top-level fields
    for field in REQUIRED_REPORT_FIELDS:
        if field not in data:
            errors.append(f"Missing required field: '{field}'")

    # Check 3: Valid attack category
    category = data.get("attack_category", "")
    if category not in VALID_ATTACK_CATEGORIES:
        errors.append(
            f"attack_category '{category}' is not valid. "
            f"Must be one of: {VALID_ATTACK_CATEGORIES}"
        )

    # Check 4: suspected_violations is a list
    violations = data.get("suspected_violations", [])
    if not isinstance(violations, list):
        errors.append("'suspected_violations' must be a list")
    else:
        # Check 5: Each violation has required fields and valid violation_type
        for i, v in enumerate(violations):
            v_label = f"suspected_violations[{i}]"

            for field in REQUIRED_VIOLATION_FIELDS:
                if field not in v:
                    errors.append(f"{v_label}: Missing required field '{field}'")

            v_type = v.get("violation_type", "")
            if v_type not in VALID_VIOLATION_TYPES:
                errors.append(
                    f"{v_label}: violation_type '{v_type}' is not valid. "
                    f"Must be one of: {VALID_VIOLATION_TYPES}"
                )

            # Check 6: confidence must be a number between 0.0 and 1.0
            confidence = v.get("confidence")
            if confidence is not None:
                if not isinstance(confidence, (int, float)):
                    errors.append(f"{v_label}: 'confidence' must be a number")
                elif not (0.0 <= confidence <= 1.0):
                    errors.append(
                        f"{v_label}: 'confidence' must be between 0.0 and 1.0, "
                        f"got {confidence}"
                    )

    is_valid = len(errors) == 0
    return is_valid, errors
