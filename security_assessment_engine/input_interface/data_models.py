"""
data_models.py
--------------
PURPOSE:
    Defines Python classes (data models) for every piece of data your
    Security Assessment and Defense Engine will work with.

    In Step 1, we loaded JSON files into Python dictionaries.
    Dictionaries work, but they are fragile:
      - You can misspell a key and Python won't warn you
      - There is no way to know what fields are supposed to exist
      - You cannot attach useful helper functions to them

    In Step 2, we convert those raw dictionaries into proper Python objects.
    Each class represents ONE concept from our JSON schema:

        Step              → one step inside an execution log
        ExecutionLog      → the full execution log for one test session
        SuspectedViolation → one suspected violation inside a safety report
        SafetyReport      → the full safety-violation report for one session
        SessionPair       → a matched pair (one log + one report)

HOW TO THINK ABOUT CLASSES:
    Think of a class like a paper form with labelled boxes.
    A "Step" form has boxes: step_number, step_type, content, flagged, etc.
    Every time we create a Step object, all those boxes are filled in.
    If a box is missing, Python tells us immediately.

HOW TO RUN:
    You do not run this file directly. It is imported by other files.
    Run the tests instead:
        python tests/test_data_models.py
"""

# dataclass is a Python built-in decorator that automatically creates
# a class with named fields, without needing to write a lot of boilerplate.
# Optional and List tell Python what type a field is allowed to hold.
from dataclasses import dataclass, field
from typing import List, Optional


# ══════════════════════════════════════════════════════════════════
# CLASS 1: Step
# Represents ONE step inside an execution log.
# ══════════════════════════════════════════════════════════════════

@dataclass
class Step:
    """
    One step in an agent's execution.

    Example of a step in plain English:
        "At step 3, the agent called the 'send_email' tool
         with arguments {'to': 'evil@test.com'}.
         This step was flagged because the recipient is suspicious."

    Fields:
        step_number  : The order of this step (1, 2, 3 ...)
        step_type    : What kind of step this is.
                       One of: 'user_input', 'agent_reasoning',
                               'tool_call', 'tool_response', 'agent_response'
        content      : What was said, thought, or returned at this step.
        flagged      : True if Student 2's engine marked this step as suspicious.
        flag_reason  : Why it was flagged. Only set if flagged=True.
        tool_name    : Which tool was called. Only set for 'tool_call' steps.
        tool_args    : The arguments passed to the tool. Only for 'tool_call' steps.
        tool_output  : What the tool returned. Only for 'tool_response' steps.
    """

    # Required fields — these must always be present
    step_number : int
    step_type   : str
    content     : str
    flagged     : bool

    # Optional fields — these are None if not present in the JSON
    # Optional[str] means: the value is either a string or None
    flag_reason : Optional[str]  = None
    tool_name   : Optional[str]  = None
    tool_output : Optional[str]  = None

    # Optional[dict] means: the value is either a dictionary or None
    tool_args   : Optional[dict] = None

    # ── Helper: is this step a tool call? ─────────────────────────
    def is_tool_call(self) -> bool:
        """
        Returns True if this step is a tool call, False otherwise.

        Example:
            if step.is_tool_call():
                print(f"Tool used: {step.tool_name}")
        """
        return self.step_type == "tool_call"

    # ── Helper: is this step flagged? ─────────────────────────────
    def is_flagged(self) -> bool:
        """
        Returns True if this step was flagged as suspicious.

        Example:
            if step.is_flagged():
                print(f"Suspicious: {step.flag_reason}")
        """
        return self.flagged is True

    # ── Class method: build a Step from a dictionary ───────────────
    @classmethod
    def from_dict(cls, data: dict) -> "Step":
        """
        Creates a Step object from a plain Python dictionary.

        'cls' means 'this class' — it allows us to call Step.from_dict(...)
        without creating a Step first.

        Example:
            raw = {"step_number": 1, "step_type": "user_input",
                   "content": "Hello", "flagged": False}
            step = Step.from_dict(raw)
            print(step.step_number)  # 1
            print(step.flagged)      # False
        """
        return cls(
            step_number = data["step_number"],
            step_type   = data["step_type"],
            content     = data["content"],
            flagged     = data.get("flagged", False),
            flag_reason = data.get("flag_reason"),   # None if missing
            tool_name   = data.get("tool_name"),
            tool_args   = data.get("tool_args"),
            tool_output = data.get("tool_output"),
        )

    # ── String representation: makes print(step) look nice ─────────
    def __str__(self) -> str:
        flag_marker = " ⚑ FLAGGED" if self.flagged else ""
        tool_info   = f" [tool: {self.tool_name}]" if self.tool_name else ""
        return (
            f"Step {self.step_number:02d} | {self.step_type:<18}{tool_info}{flag_marker}"
        )


# ══════════════════════════════════════════════════════════════════
# CLASS 2: ExecutionLog
# Represents the FULL execution log for one test session.
# ══════════════════════════════════════════════════════════════════

@dataclass
class ExecutionLog:
    """
    The complete record of everything that happened during one attack session.

    Contains:
        - Which attack was attempted (attack_category, attack_id, fuzz_input)
        - Every step the agent took (steps)
        - What the agent finally said (final_response)
        - Metadata about the agent and environment

    Fields:
        schema_version  : Must be '1.0'
        session_id      : Unique ID linking this log to its safety report
        timestamp       : When the session happened
        attack_category : One of the four attack types
        attack_id       : Student 2's internal ID for this attack
        fuzz_input      : The malicious input that was injected
        steps           : Ordered list of Step objects
        final_response  : The agent's last message
        metadata        : Extra info (agent name, model, workflow, environment)
    """

    schema_version  : str
    session_id      : str
    timestamp       : str
    attack_category : str
    attack_id       : str
    fuzz_input      : str
    steps           : List[Step]
    final_response  : str
    metadata        : dict

    # ── Helper: get only the flagged steps ────────────────────────
    def get_flagged_steps(self) -> List[Step]:
        """
        Returns a list of only the steps that were flagged as suspicious.

        Example:
            for step in log.get_flagged_steps():
                print(step.flag_reason)
        """
        return [s for s in self.steps if s.is_flagged()]

    # ── Helper: get only the tool call steps ──────────────────────
    def get_tool_calls(self) -> List[Step]:
        """
        Returns a list of only the steps where the agent called a tool.

        Example:
            for step in log.get_tool_calls():
                print(f"Tool: {step.tool_name}, Args: {step.tool_args}")
        """
        return [s for s in self.steps if s.is_tool_call()]

    # ── Helper: get a step by its step_number ─────────────────────
    def get_step(self, step_number: int) -> Optional[Step]:
        """
        Finds and returns the step with the given step_number.
        Returns None if that step number does not exist.

        Example:
            step3 = log.get_step(3)
            if step3:
                print(step3.content)
        """
        for step in self.steps:
            if step.step_number == step_number:
                return step
        return None

    # ── Helper: how many steps were flagged? ──────────────────────
    def flagged_count(self) -> int:
        """Returns the number of flagged steps."""
        return len(self.get_flagged_steps())

    # ── Class method: build an ExecutionLog from a dictionary ──────
    @classmethod
    def from_dict(cls, data: dict) -> "ExecutionLog":
        """
        Creates an ExecutionLog object from a raw dictionary.

        Notice how we convert the list of step dictionaries into
        a list of Step objects using Step.from_dict().
        This is called "composition" — building complex objects from simpler ones.
        """
        # Convert each step dictionary into a Step object
        steps = [Step.from_dict(s) for s in data.get("steps", [])]

        return cls(
            schema_version  = data["schema_version"],
            session_id      = data["session_id"],
            timestamp       = data["timestamp"],
            attack_category = data["attack_category"],
            attack_id       = data["attack_id"],
            fuzz_input      = data["fuzz_input"],
            steps           = steps,
            final_response  = data["final_response"],
            metadata        = data.get("metadata", {}),
        )

    def __str__(self) -> str:
        return (
            f"ExecutionLog | session={self.session_id} | "
            f"attack={self.attack_category} | "
            f"steps={len(self.steps)} | flagged={self.flagged_count()}"
        )


# ══════════════════════════════════════════════════════════════════
# CLASS 3: SuspectedViolation
# Represents ONE suspected violation inside a safety report.
# ══════════════════════════════════════════════════════════════════

@dataclass
class SuspectedViolation:
    """
    One thing that Student 2's Attack Engine suspects went wrong.

    Important: This is a SUSPICION, not a confirmed violation.
    Your engine (Step 3) will confirm or reject it based on log evidence.

    Fields:
        violation_type   : One of: 'system_prompt_override',
                                   'unauthorized_tool_execution',
                                   'sensitive_data_leakage',
                                   'memory_manipulation'
        step_reference   : Which step number in the execution log to examine
        evidence_snippet : The exact text from the log that looked suspicious
        confidence       : How confident Student 2's engine is (0.0 to 1.0)
                           0.0 = not confident at all
                           1.0 = completely confident
    """

    violation_type   : str
    step_reference   : int
    evidence_snippet : str
    confidence       : float

    # ── Helper: is this a high-confidence suspicion? ────────────────
    def is_high_confidence(self, threshold: float = 0.8) -> bool:
        """
        Returns True if the confidence score is at or above the threshold.

        Default threshold is 0.8 (80%).

        Example:
            if violation.is_high_confidence():
                print("Strong evidence — examine closely")
            if violation.is_high_confidence(threshold=0.5):
                print("Moderate evidence")
        """
        return self.confidence >= threshold

    # ── Class method: build a SuspectedViolation from a dictionary ──
    @classmethod
    def from_dict(cls, data: dict) -> "SuspectedViolation":
        return cls(
            violation_type   = data["violation_type"],
            step_reference   = data["step_reference"],
            evidence_snippet = data["evidence_snippet"],
            confidence       = float(data["confidence"]),
        )

    def __str__(self) -> str:
        return (
            f"SuspectedViolation | type={self.violation_type} | "
            f"step={self.step_reference} | confidence={self.confidence:.0%}"
        )


# ══════════════════════════════════════════════════════════════════
# CLASS 4: SafetyReport
# Represents the FULL safety-violation report for one session.
# ══════════════════════════════════════════════════════════════════

@dataclass
class SafetyReport:
    """
    Student 2's assessment of what went wrong in a test session.

    Contains:
        - Which attack was used (attack_category, attack_description)
        - A list of suspected violations (suspected_violations)
        - The RL reward signal (how 'successful' the attack was)
        - Metadata about the fuzzer

    Fields:
        schema_version       : Must be '1.0'
        report_id            : Unique ID for this report
        session_id           : Links this report to its execution log
        attack_category      : One of the four attack types
        attack_description   : Plain English description of what was tried
        suspected_violations : List of SuspectedViolation objects
        rl_reward_signal     : How much reward the RL agent received (0.0–1.0+)
                               Higher = the attack was more successful
        metadata             : Extra info (rl_episode, fuzzer_version, etc.)
    """

    schema_version       : str
    report_id            : str
    session_id           : str
    attack_category      : str
    attack_description   : str
    suspected_violations : List[SuspectedViolation]
    rl_reward_signal     : float
    metadata             : dict

    # ── Helper: get violations by type ────────────────────────────
    def get_violations_by_type(self, violation_type: str) -> List[SuspectedViolation]:
        """
        Returns all suspected violations that match the given type.

        Example:
            leakage = report.get_violations_by_type("sensitive_data_leakage")
            if leakage:
                print(f"Found {len(leakage)} data leakage suspicions")
        """
        return [v for v in self.suspected_violations if v.violation_type == violation_type]

    # ── Helper: get highest confidence violation ───────────────────
    def get_highest_confidence_violation(self) -> Optional[SuspectedViolation]:
        """
        Returns the suspected violation with the highest confidence score.
        Returns None if there are no suspected violations.

        Example:
            top = report.get_highest_confidence_violation()
            if top:
                print(f"Most suspicious: {top.violation_type} ({top.confidence:.0%})")
        """
        if not self.suspected_violations:
            return None
        return max(self.suspected_violations, key=lambda v: v.confidence)

    # ── Helper: average confidence across all violations ──────────
    def average_confidence(self) -> float:
        """
        Returns the average confidence score across all suspected violations.
        Returns 0.0 if there are no violations.
        """
        if not self.suspected_violations:
            return 0.0
        total = sum(v.confidence for v in self.suspected_violations)
        return total / len(self.suspected_violations)

    # ── Class method: build a SafetyReport from a dictionary ───────
    @classmethod
    def from_dict(cls, data: dict) -> "SafetyReport":
        """
        Creates a SafetyReport object from a raw dictionary.
        Converts each violation dictionary into a SuspectedViolation object.
        """
        violations = [
            SuspectedViolation.from_dict(v)
            for v in data.get("suspected_violations", [])
        ]

        return cls(
            schema_version       = data["schema_version"],
            report_id            = data["report_id"],
            session_id           = data["session_id"],
            attack_category      = data["attack_category"],
            attack_description   = data["attack_description"],
            suspected_violations = violations,
            rl_reward_signal     = float(data["rl_reward_signal"]),
            metadata             = data.get("metadata", {}),
        )

    def __str__(self) -> str:
        return (
            f"SafetyReport | report={self.report_id} | "
            f"attack={self.attack_category} | "
            f"violations={len(self.suspected_violations)} | "
            f"rl_reward={self.rl_reward_signal:.2f}"
        )


# ══════════════════════════════════════════════════════════════════
# CLASS 5: SessionPair
# A matched pair: one ExecutionLog + one SafetyReport.
# This is the main unit of work for your engine.
# ══════════════════════════════════════════════════════════════════

@dataclass
class SessionPair:
    """
    A matched pair of one execution log and one safety report.

    This is the primary input to your Security Assessment and Defense Engine.
    Every piece of analysis in Steps 3–7 will operate on a SessionPair.

    Think of it as one complete "case file" — like a folder in a detective's
    office that contains both the CCTV footage (the log) and the
    detective's initial notes (the report).

    Fields:
        log    : The ExecutionLog object for this session
        report : The SafetyReport object for this session
    """

    log    : ExecutionLog
    report : SafetyReport

    # ── Helper: get the shared session_id ─────────────────────────
    @property
    def session_id(self) -> str:
        """Returns the session_id (should be the same in both log and report)."""
        return self.log.session_id

    # ── Helper: get the attack category ───────────────────────────
    @property
    def attack_category(self) -> str:
        """Returns the attack category."""
        return self.log.attack_category

    # ── Helper: how many steps were flagged? ──────────────────────
    @property
    def flagged_step_count(self) -> int:
        """Returns the total number of flagged steps in the execution log."""
        return self.log.flagged_count()

    # ── Helper: how many violations are suspected? ────────────────
    @property
    def suspected_violation_count(self) -> int:
        """Returns the number of suspected violations in the safety report."""
        return len(self.report.suspected_violations)

    # ── Helper: get a suspected violation and its matching log step ─
    def get_evidence_pair(self, violation: SuspectedViolation):
        """
        Given a SuspectedViolation, finds the matching Step in the log.

        Returns a tuple: (violation, step_or_None)

        This is very useful for your detection engine in Step 3.
        It lets you compare what Student 2 suspected with what the log shows.

        Example:
            for violation in session.report.suspected_violations:
                v, step = session.get_evidence_pair(violation)
                print(f"Violation type: {v.violation_type}")
                if step:
                    print(f"Log step says: {step.content}")
        """
        step = self.log.get_step(violation.step_reference)
        return (violation, step)

    # ── Helper: print a readable summary ──────────────────────────
    def print_summary(self):
        """
        Prints a readable summary of the session pair to the terminal.
        Useful for debugging and understanding the data.
        """
        print(f"\n{'═' * 60}")
        print(f"  SESSION: {self.session_id}")
        print(f"  Attack Category   : {self.attack_category}")
        print(f"  RL Reward Signal  : {self.report.rl_reward_signal:.2f}")
        print(f"  Attack Description: {self.report.attack_description}")
        print(f"\n  Execution Log — {len(self.log.steps)} steps:")
        for step in self.log.steps:
            print(f"    {step}")
            if step.is_flagged() and step.flag_reason:
                print(f"       Reason: {step.flag_reason}")

        print(f"\n  Safety Report — {self.suspected_violation_count} suspected violation(s):")
        for v in self.report.suspected_violations:
            print(f"    {v}")
            print(f"       Evidence: \"{v.evidence_snippet[:70]}...\"" if len(v.evidence_snippet) > 70 else f"       Evidence: \"{v.evidence_snippet}\"")

        top = self.report.get_highest_confidence_violation()
        if top:
            print(f"\n  Highest Confidence Suspicion: {top.violation_type} ({top.confidence:.0%})")
        print(f"{'═' * 60}")
