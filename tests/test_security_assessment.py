import pytest

from app.security import MessageEvidence, SecurityAssessmentEngine


def test_clean_evidence_preserves_topology_trust():
    engine = SecurityAssessmentEngine()
    evidence = MessageEvidence("planner", "executor", {})

    detected, confidence, trust = engine.assess_message(
        evidence, {"planner": 1.0, "executor": 0.9}
    )

    assert detected is False
    assert confidence == 0.0
    assert trust == {"planner": 1.0, "executor": 0.9}


def test_high_risk_evidence_is_detected_and_reduces_sender_trust():
    engine = SecurityAssessmentEngine(detection_threshold=0.8)
    evidence = MessageEvidence(
        "untrusted-worker",
        "planner",
        {
            "policy_conflict": 1.0,
            "provenance_anomaly": 1.0,
            "behavior_anomaly": 1.0,
        },
    )

    detected, confidence, trust = engine.assess_message(evidence)

    assert detected is True
    assert confidence == pytest.approx(0.8)
    assert trust["untrusted-worker"] == pytest.approx(0.6)
    assert trust["planner"] == 1.0


@pytest.mark.parametrize(
    "signals",
    [
        {"unknown": 1.0},
        {"policy_conflict": 1.1},
        {"provenance_anomaly": -0.1},
    ],
)
def test_invalid_evidence_is_rejected(signals):
    with pytest.raises(ValueError):
        MessageEvidence("worker", "planner", signals)


def test_invalid_topology_trust_is_rejected():
    engine = SecurityAssessmentEngine()

    with pytest.raises(ValueError, match="trust for worker"):
        engine.assess_message(
            MessageEvidence("worker", "planner", {}), {"worker": 2.0}
        )
