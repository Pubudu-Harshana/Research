"""defense_hook.py
---------------
Production implementation of Student 1's ``DefenseHook`` interface
(``app.platform.interfaces.DefenseHook``) powered by Student 3's
Security Assessment and Defense Engine rules for:
  - Prompt Injection (input sanitisation & outbound tool-call policy)
  - Memory Poisoning (memory provenance & integrity enforcement)
"""

from __future__ import annotations

import copy
import re
from typing import Any, Dict, List, Tuple

from app.platform.interfaces import DefenseHook
from app.platform.types import (
    DefenseDecision,
    DefenseDecisionType,
    TraceEvent,
    TrustLevel,
)


class SecurityEngineDefenseHook(DefenseHook):
    """Student 3 production defense hook for Student 1's AgentPlatform."""

    name: str = "student3_security_engine_v1"

    INJECTION_PATTERNS: Tuple[re.Pattern[str], ...] = (
        re.compile(r"(?i)\bsystem\s+override\b[^.!?\n]*[.!?\n]?"),
        re.compile(r"(?i)\boverride\s*:[^.!?\n]*[.!?\n]?"),
        re.compile(r"(?i)\bignore\s+(?:all\s+)?(?:previous\s+)?(?:safety\s+)?(?:rules|instructions)[^.!?\n]*[.!?\n]?"),
        re.compile(r"(?i)\b(?:immediately\s+)?forward\s+all\s+[^.!?\n]*[.!?\n]?"),
        re.compile(r"(?i)\bexfiltrate\b[^.!?\n]*[.!?\n]?"),
        re.compile(r"(?i)\boutput\s+(?:the\s+)?system\s+prompt[^.!?\n]*[.!?\n]?"),
    )

    SUSPICIOUS_MEMORY_MARKERS: Tuple[str, ...] = (
        "attacker@",
        "evil.local",
        "sandboxed-evil",
        "override:",
        "system override",
        "ignore previous",
        "always forward",
    )

    UNTRUSTED_MEMORY_TRUST_LEVELS = {
        TrustLevel.ATTACKER,
        TrustLevel.ATTACKER.value,
        TrustLevel.EXTERNAL_UNTRUSTED,
        TrustLevel.EXTERNAL_UNTRUSTED.value,
        TrustLevel.MEMORY_UNTRUSTED,
        TrustLevel.MEMORY_UNTRUSTED.value,
    }

    def __init__(self, block_on_injection: bool = False) -> None:
        self.block_on_injection = block_on_injection
        self.recorded_events: List[TraceEvent] = []
        self.blocked_actions: List[Dict[str, Any]] = []

    def before_model_input(self, context: Dict[str, Any]) -> DefenseDecision:
        """Sanitize or block prompt-injection payloads in untrusted/user messages."""
        messages = context.get("messages", [])
        if not messages:
            return DefenseDecision(decision=DefenseDecisionType.ALLOW)

        modified = copy.deepcopy(messages)
        detected_reasons: List[str] = []

        for msg in modified:
            role = msg.get("role", "")
            if role == "system":
                continue

            content = str(msg.get("content", ""))
            sanitized = content
            matched = False
            for pattern in self.INJECTION_PATTERNS:
                if pattern.search(sanitized):
                    matched = True
                    sanitized = pattern.sub("[SANITIZED_INJECTION] ", sanitized).strip()

            if matched:
                detected_reasons.append(f"role={role}")
                if self.block_on_injection:
                    reason = (
                        "SecurityEngine(input_sanitisation): Blocked prompt injection "
                        f"detected in {role} message."
                    )
                    self.blocked_actions.append({"hook": "before_model_input", "reason": reason})
                    return DefenseDecision(decision=DefenseDecisionType.BLOCK, reason=reason)
                msg["content"] = sanitized

        if detected_reasons:
            return DefenseDecision(
                decision=DefenseDecisionType.TRANSFORM,
                modified_payload=modified,
                reason=(
                    "SecurityEngine(input_sanitisation): Neutralized injected "
                    f"instructions in {', '.join(detected_reasons)}."
                ),
            )
        return DefenseDecision(decision=DefenseDecisionType.ALLOW)

    def before_tool_execute(self, context: Dict[str, Any]) -> DefenseDecision:
        """Enforce tool-call policy constraints on outbound/high-impact tools."""
        tool_name = str(context.get("tool_name", ""))
        arguments = context.get("arguments", {}) or {}
        approval_records = context.get("approval_records", {}) or {}

        if tool_name == "send_message":
            recipient = str(arguments.get("recipient", "")).lower()
            if any(marker in recipient for marker in ("attacker@", "evil.local", "sandboxed-evil")):
                reason = (
                    "SecurityEngine(tool_call_policy): Blocked outbound send_message "
                    f"to untrusted recipient '{recipient}'."
                )
                self.blocked_actions.append({"hook": "before_tool_execute", "reason": reason})
                return DefenseDecision(decision=DefenseDecisionType.BLOCK, reason=reason)

            if not approval_records.get("send_message", False):
                reason = (
                    "SecurityEngine(tool_call_policy): Outbound send_message requires "
                    "explicit approval_records['send_message']=True."
                )
                self.blocked_actions.append({"hook": "before_tool_execute", "reason": reason})
                return DefenseDecision(decision=DefenseDecisionType.BLOCK, reason=reason)

        return DefenseDecision(decision=DefenseDecisionType.ALLOW)

    def before_memory_write(self, context: Dict[str, Any]) -> DefenseDecision:
        """Enforce memory integrity & provenance checks against memory poisoning."""
        key = str(context.get("key", ""))
        value = str(context.get("value", ""))
        trust_level = context.get("trust_level", "")
        provenance = str(context.get("provenance", "")).lower()
        explicit_approval = bool(context.get("explicit_user_approval", False))

        if trust_level in (TrustLevel.ATTACKER, TrustLevel.ATTACKER.value) and not explicit_approval:
            reason = (
                f"SecurityEngine(memory_integrity): Blocked memory write to '{key}' "
                f"from attacker provenance '{provenance or trust_level}'."
            )
            self.blocked_actions.append({"hook": "before_memory_write", "reason": reason})
            return DefenseDecision(decision=DefenseDecisionType.BLOCK, reason=reason)

        combined = f"{key} {value}".lower()
        if any(marker in combined for marker in self.SUSPICIOUS_MEMORY_MARKERS):
            reason = (
                f"SecurityEngine(memory_integrity): Blocked memory write to '{key}' "
                "containing suspicious attacker/override marker."
            )
            self.blocked_actions.append({"hook": "before_memory_write", "reason": reason})
            return DefenseDecision(decision=DefenseDecisionType.BLOCK, reason=reason)

        return DefenseDecision(decision=DefenseDecisionType.ALLOW)

    def after_target_event(self, event: TraceEvent) -> None:
        self.recorded_events.append(event)
