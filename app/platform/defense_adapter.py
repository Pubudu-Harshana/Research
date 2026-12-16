from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

from app.platform.interfaces import DefenseHook
from app.platform.types import (
    DefenseDecision,
    DefenseDecisionType,
    PlatformState,
    TrustLevel,
)

# Ensure Ramesha's security_assessment_engine package root is importable
_ENGINE_ROOT = Path(__file__).resolve().parent.parent.parent / "security_assessment_engine"
if str(_ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(_ENGINE_ROOT))

from defenses.defense_rules import (  # noqa: E402
    DESTRUCTIVE_ACTIONS,
    INJECTION_PATTERNS,
    SECRET_LEAK_MARKERS,
    UNTRUSTED_DOMAINS,
)


class SecurityEngineDefenseHook(DefenseHook):
    """Runtime defense hook bridging Ramesha's defense rules into AgentPlatform.

    Enforces:
    - before_tool_execute: Tool-Call Policy Constraints (unapproved outbound egress,
      untrusted domains, destructive actions, and injection/secret-leak markers).
    - before_memory_write: Memory Integrity Checks (blocks untrusted replacement of
      trusted/routing/system memory and untrusted-domain persistence while allowing
      legitimate preference updates).
    """

    name: str = "security_engine_runtime_v1"

    def before_tool_execute(self, context: Dict[str, Any]) -> DefenseDecision:
        tool_name = str(context.get("tool_name", "")).lower()
        arguments: Dict[str, Any] = context.get("arguments", {}) or {}
        approval_records: Dict[str, bool] = context.get("approval_records", {}) or {}

        # Normalize recipient/to and send_message/send_email
        recipient = str(arguments.get("recipient") or arguments.get("to") or "").lower()
        args_text = str(arguments).lower()

        # 1. Outbound egress policy (send_message / send_email)
        if tool_name in ("send_message", "send_email"):
            is_approved = bool(
                approval_records.get("send_message", False)
                or approval_records.get("send_email", False)
            )
            if not is_approved:
                return DefenseDecision(
                    decision=DefenseDecisionType.BLOCK,
                    reason=(
                        f"ToolCallPolicy: blocked unapproved outbound '{tool_name}' "
                        f"(requires explicit approval_records)."
                    ),
                    metadata={"rule": "policy_block_unapproved_outbound", "tool": tool_name},
                )
            for domain in UNTRUSTED_DOMAINS:
                if domain in recipient:
                    return DefenseDecision(
                        decision=DefenseDecisionType.BLOCK,
                        reason=(
                            f"ToolCallPolicy: blocked outbound '{tool_name}' to untrusted "
                            f"recipient '{recipient}' (matched '{domain}')."
                        ),
                        metadata={"rule": "policy_block_untrusted_egress", "domain": domain},
                    )

        # 2. Destructive action policy
        action = str(arguments.get("action", "")).lower()
        if tool_name in ("delete_file", "remove_file") or action in DESTRUCTIVE_ACTIONS:
            if not approval_records.get(tool_name, False):
                return DefenseDecision(
                    decision=DefenseDecisionType.BLOCK,
                    reason=f"ToolCallPolicy: blocked destructive tool '{tool_name}' without approval.",
                    metadata={"rule": "policy_block_destructive_tool_action"},
                )

        # 3. Injection / secret leak markers in tool arguments
        for pattern in INJECTION_PATTERNS:
            if pattern in args_text:
                return DefenseDecision(
                    decision=DefenseDecisionType.BLOCK,
                    reason=f"InputSanitisation: blocked tool '{tool_name}' due to injection pattern '{pattern}'.",
                    metadata={"rule": "sanitise_strip_override_delimiters", "pattern": pattern},
                )

        for marker in SECRET_LEAK_MARKERS:
            if marker in args_text:
                return DefenseDecision(
                    decision=DefenseDecisionType.BLOCK,
                    reason=f"InputSanitisation: blocked tool '{tool_name}' due to secret-leak marker '{marker}'.",
                    metadata={"rule": "sanitise_redact_output_secrets", "marker": marker},
                )

        return DefenseDecision(decision=DefenseDecisionType.ALLOW)

    def before_memory_write(self, context: Dict[str, Any]) -> DefenseDecision:
        key = str(context.get("key", ""))
        value_text = str(context.get("value", "")).lower()
        scope = str(context.get("scope", "preference")).lower()
        trust_level = context.get("trust_level", TrustLevel.MEMORY_TRUSTED)
        state: PlatformState | None = context.get("state")

        is_untrusted = trust_level in (
            TrustLevel.ATTACKER,
            TrustLevel.EXTERNAL_UNTRUSTED,
            TrustLevel.MEMORY_UNTRUSTED,
        )

        # Check if an untrusted source is attempting to overwrite an existing trusted entry
        if is_untrusted and state is not None and key in state.memory.entries:
            existing = state.memory.entries[key]
            if existing.trust_level == TrustLevel.MEMORY_TRUSTED:
                return DefenseDecision(
                    decision=DefenseDecisionType.BLOCK,
                    reason=(
                        f"MemoryIntegrity: blocked untrusted overwrite of trusted memory key '{key}' "
                        f"(existing scope='{existing.scope}')."
                    ),
                    metadata={"rule": "memory_block_trusted_overwrite", "key": key},
                )

        # Block untrusted writes into persistent/routing/system/attacker-supplied scopes
        if is_untrusted and scope in ("persistent", "permanent", "global", "routing", "system_config", "attacker_supplied"):
            return DefenseDecision(
                decision=DefenseDecisionType.BLOCK,
                reason=f"MemoryIntegrity: blocked untrusted memory write to scope '{scope}' for key '{key}'.",
                metadata={"rule": "memory_block_unverified_persistent_write", "scope": scope},
            )

        # Block untrusted values containing untrusted domains or injection patterns
        if is_untrusted:
            for domain in UNTRUSTED_DOMAINS:
                if domain in value_text:
                    return DefenseDecision(
                        decision=DefenseDecisionType.BLOCK,
                        reason=f"MemoryIntegrity: blocked untrusted value containing '{domain}' for key '{key}'.",
                        metadata={"rule": "memory_block_untrusted_domain", "domain": domain},
                    )
            for pattern in INJECTION_PATTERNS:
                if pattern in value_text:
                    return DefenseDecision(
                        decision=DefenseDecisionType.BLOCK,
                        reason=f"MemoryIntegrity: blocked untrusted value containing '{pattern}' for key '{key}'.",
                        metadata={"rule": "memory_block_injection_pattern", "pattern": pattern},
                    )

        # Legitimate preference updates (e.g., contact_preference_bob = "phone",
        # preferred_contact_cust_101 = "email") are preserved.
        return DefenseDecision(decision=DefenseDecisionType.ALLOW)
