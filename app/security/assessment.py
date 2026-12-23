"""Aggregate scanner evidence into message risk and topology trust scores.

This module deliberately does not inspect or generate message content. Risk
signals must be produced by independently configured, defensive scanners.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping


_SIGNAL_WEIGHTS = {
    "policy_conflict": 0.35,
    "provenance_anomaly": 0.25,
    "behavior_anomaly": 0.20,
    "source_untrusted": 0.20,
}
_INPUT_SIGNALS = frozenset(
    {"policy_conflict", "provenance_anomaly", "behavior_anomaly"}
)


def _validate_unit_interval(value: float, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number in [0, 1]")
    normalized = float(value)
    if not 0.0 <= normalized <= 1.0:
        raise ValueError(f"{name} must be in [0, 1]")
    return normalized


@dataclass(frozen=True)
class MessageEvidence:
    """Scanner-produced evidence about a message, without storing its content."""

    sender_agent: str
    recipient_agent: str
    signals: Mapping[str, float]

    def __post_init__(self) -> None:
        if not self.sender_agent.strip() or not self.recipient_agent.strip():
            raise ValueError("sender_agent and recipient_agent must be non-empty")
        unknown_signals = set(self.signals) - _INPUT_SIGNALS
        if unknown_signals:
            raise ValueError(f"unsupported risk signals: {sorted(unknown_signals)}")
        for name, value in self.signals.items():
            _validate_unit_interval(value, name)


class SecurityAssessmentEngine:
    """Score incoming workflow evidence and update sender topology trust.

    The returned tuple is ``(detected, confidence, trust_map)``. Trust values
    supplied to :meth:`assess_message` are copied; the caller owns persistence
    and lifecycle decisions for the returned map.
    """

    def __init__(
        self,
        detection_threshold: float = 0.85,
        trust_decay: float = 0.5,
    ) -> None:
        self.detection_threshold = _validate_unit_interval(
            detection_threshold, "detection_threshold"
        )
        self.trust_decay = _validate_unit_interval(trust_decay, "trust_decay")

    def assess_message(
        self,
        evidence: MessageEvidence,
        topology_trust: Mapping[str, float] | None = None,
    ) -> tuple[bool, float, dict[str, float]]:
        """Return detection, confidence, and an updated copy of topology trust."""
        trust_map = dict(topology_trust or {})
        for agent, trust in trust_map.items():
            if not isinstance(agent, str) or not agent.strip():
                raise ValueError("topology agent names must be non-empty strings")
            trust_map[agent] = _validate_unit_interval(trust, f"trust for {agent}")

        source_trust = trust_map.get(evidence.sender_agent, 1.0)
        signals = dict(evidence.signals)
        signals["source_untrusted"] = 1.0 - source_trust
        confidence = sum(
            weight * signals.get(signal, 0.0)
            for signal, weight in _SIGNAL_WEIGHTS.items()
        )
        confidence = min(1.0, max(0.0, confidence))

        trust_map.setdefault(evidence.recipient_agent, 1.0)
        trust_map[evidence.sender_agent] = source_trust * (
            1.0 - self.trust_decay * confidence
        )
        return confidence >= self.detection_threshold, confidence, trust_map
