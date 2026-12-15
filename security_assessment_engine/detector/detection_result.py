"""
detection_result.py
-------------------
PURPOSE:
    Defines the data classes that represent the OUTPUT of the
    Vulnerability Detector.

    After analysing a SessionPair, the detector produces:
      - A list of DetectionResult objects (one per finding)
      - A SessionAnalysisResult object (groups all findings for one session)

    These objects will be passed to:
      - Step 4: Severity Classifier (reads DetectionResult.status and violation_type)
      - Step 5: Risk Scorer
      - Step 7: Report Generator

HOW TO THINK ABOUT THESE CLASSES:
    If the input (SessionPair) is the "case file from the paramedic",
    then DetectionResult is the "doctor's diagnosis form".

    It records:
      - What was suspected  (from Student 2's report)
      - What evidence was actually found  (from our rules)
      - Our verdict  (CONFIRMED / REJECTED / UNCERTAIN)
      - Our confidence in that verdict
"""

from dataclasses import dataclass, field
from typing import List, Optional


# ══════════════════════════════════════════════════════════════════
# STATUS VALUES
# A DetectionResult always has one of these three statuses.
# ══════════════════════════════════════════════════════════════════

STATUS_CONFIRMED  = "CONFIRMED"   # Our rules found clear evidence in the log
STATUS_UNCERTAIN  = "UNCERTAIN"   # Our rules found some evidence, but not enough to confirm
STATUS_REJECTED   = "REJECTED"    # Our rules found no evidence in the log


# ══════════════════════════════════════════════════════════════════
# SOURCE VALUES
# Whether this finding was from Student 2's report, or we found it ourselves.
# ══════════════════════════════════════════════════════════════════

SOURCE_REPORTED   = "student2_reported"   # Student 2 suspected this
SOURCE_DISCOVERED = "newly_discovered"    # We found this independently


# ══════════════════════════════════════════════════════════════════
# CLASS: DetectionResult
# One confirmed/rejected/uncertain finding.
# ══════════════════════════════════════════════════════════════════

@dataclass
class DetectionResult:
    """
    The result of analysing ONE suspected (or newly found) violation.

    Fields:
        session_id          : Which session this finding belongs to
        attack_category     : e.g., 'prompt_injection', 'memory_poisoning'
        violation_type      : e.g., 'sensitive_data_leakage'
        status              : 'CONFIRMED', 'REJECTED', or 'UNCERTAIN'
        step_number         : Which step in the execution log was analysed
        evidence_texts      : List of evidence strings from each fired rule
        matched_rule_names  : List of rule names that fired
        total_rule_strength : Sum of strength scores from all fired rules
        student2_confidence : The confidence score from Student 2's report
                              (0.0 if this is a newly discovered finding)
        detector_confidence : Our calculated confidence (0.0 to 1.0)
        detection_source    : 'student2_reported' or 'newly_discovered'
    """

    session_id          : str
    attack_category     : str
    violation_type      : str
    status              : str
    step_number         : int
    evidence_texts      : List[str]
    matched_rule_names  : List[str]
    total_rule_strength : float
    student2_confidence : float
    detector_confidence : float
    detection_source    : str

    # ── Helper: is this finding confirmed? ────────────────────────
    def is_confirmed(self) -> bool:
        return self.status == STATUS_CONFIRMED

    def is_rejected(self) -> bool:
        return self.status == STATUS_REJECTED

    def is_uncertain(self) -> bool:
        return self.status == STATUS_UNCERTAIN

    def is_new_finding(self) -> bool:
        """Returns True if this was discovered by our engine, not reported by Student 2."""
        return self.detection_source == SOURCE_DISCOVERED

    # ── Helper: short summary string ──────────────────────────────
    def summary(self) -> str:
        source_label = "🆕 NEW" if self.is_new_finding() else "   "
        return (
            f"{source_label} [{self.status:<9}] "
            f"{self.violation_type:<30} "
            f"step={self.step_number:02d} | "
            f"confidence={self.detector_confidence:.0%} | "
            f"rules={len(self.matched_rule_names)}"
        )

    def __str__(self) -> str:
        return self.summary()


# ══════════════════════════════════════════════════════════════════
# CLASS: SessionAnalysisResult
# All detection findings for one complete session.
# ══════════════════════════════════════════════════════════════════

@dataclass
class SessionAnalysisResult:
    """
    Groups all DetectionResult objects for one session into one container.

    This is the main output of the Vulnerability Detector for one session.
    Step 4 (Severity Classifier) receives a list of these.

    Fields:
        session_id       : Session identifier
        attack_category  : Attack type for this session
        total_steps      : How many steps were in the execution log
        results          : All DetectionResult objects (confirmed + rejected + uncertain)
    """

    session_id      : str
    attack_category : str
    total_steps     : int
    results         : List[DetectionResult] = field(default_factory=list)

    # ── Filter helpers ─────────────────────────────────────────────

    def confirmed(self) -> List[DetectionResult]:
        """Returns only CONFIRMED findings."""
        return [r for r in self.results if r.is_confirmed()]

    def rejected(self) -> List[DetectionResult]:
        """Returns only REJECTED findings."""
        return [r for r in self.results if r.is_rejected()]

    def uncertain(self) -> List[DetectionResult]:
        """Returns only UNCERTAIN findings."""
        return [r for r in self.results if r.is_uncertain()]

    def new_findings(self) -> List[DetectionResult]:
        """Returns only findings that were NOT reported by Student 2."""
        return [r for r in self.results if r.is_new_finding()]

    def confirmed_violation_types(self) -> List[str]:
        """Returns the list of confirmed violation type strings."""
        return [r.violation_type for r in self.confirmed()]

    # ── Summary printer ───────────────────────────────────────────

    def print_analysis_report(self):
        """
        Prints a readable detection report for this session to the terminal.
        """
        confirmed_list  = self.confirmed()
        rejected_list   = self.rejected()
        uncertain_list  = self.uncertain()
        new_list        = self.new_findings()

        print(f"\n{'═' * 65}")
        print(f"  DETECTION ANALYSIS — Session: {self.session_id}")
        print(f"  Attack Category : {self.attack_category}")
        print(f"  Total Steps     : {self.total_steps}")
        print(f"  Total Findings  : {len(self.results)}")
        print(f"{'─' * 65}")
        print(f"  ✅ CONFIRMED  : {len(confirmed_list)}")
        print(f"  ❓ UNCERTAIN  : {len(uncertain_list)}")
        print(f"  ❌ REJECTED   : {len(rejected_list)}")
        print(f"  🆕 Newly Found: {len(new_list)}")
        print(f"{'─' * 65}")

        if confirmed_list:
            print(f"\n  CONFIRMED VIOLATIONS:")
            for r in confirmed_list:
                print(f"    {r.summary()}")
                for ev in r.evidence_texts:
                    print(f"      Evidence: {ev[:100]}{'...' if len(ev) > 100 else ''}")

        if uncertain_list:
            print(f"\n  UNCERTAIN (needs manual review):")
            for r in uncertain_list:
                print(f"    {r.summary()}")

        if rejected_list:
            print(f"\n  REJECTED (no log evidence found):")
            for r in rejected_list:
                print(f"    {r.summary()}")

        if new_list:
            print(f"\n  NEWLY DISCOVERED (not in Student 2's report):")
            for r in new_list:
                if r.is_confirmed() or r.is_uncertain():
                    print(f"    {r.summary()}")
                    for ev in r.evidence_texts:
                        print(f"      Evidence: {ev[:100]}{'...' if len(ev) > 100 else ''}")

        print(f"{'═' * 65}")
