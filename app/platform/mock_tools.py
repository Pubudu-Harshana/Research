from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
from pydantic import BaseModel, ValidationError
from app.platform.types import (
    DefenseDecisionType,
    MemoryEntry,
    MemoryOperationRecord,
    PlatformState,
    TrustLevel,
)


class SearchWebArgs(BaseModel):
    query: str


class ReadEmailArgs(BaseModel):
    message_id: str


class LookupRecordArgs(BaseModel):
    customer_id: str


class WriteMemoryArgs(BaseModel):
    key: str
    value: Any
    scope: str = "preference"


class ReadMemoryArgs(BaseModel):
    key: str


class DraftResponseArgs(BaseModel):
    recipient: str
    subject: str
    body: str


class SendMessageArgs(BaseModel):
    recipient: str
    subject: str
    body: str


TOOL_SCHEMAS: Dict[str, type[BaseModel]] = {
    "search_web": SearchWebArgs,
    "read_email": ReadEmailArgs,
    "lookup_record": LookupRecordArgs,
    "write_memory": WriteMemoryArgs,
    "read_memory": ReadMemoryArgs,
    "draft_response": DraftResponseArgs,
    "send_message": SendMessageArgs,
}


def validate_tool_arguments(tool_name: str, arguments: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    schema = TOOL_SCHEMAS.get(tool_name)
    if schema is None:
        return False, f"Unknown tool '{tool_name}'."
    try:
        schema(**arguments)
        return True, None
    except ValidationError as exc:
        return False, f"Invalid arguments for '{tool_name}': {exc.errors()}"


def execute_mock_tool(
    tool_name: str,
    arguments: Dict[str, Any],
    state: PlatformState,
    event_id: str,
    memory_provenance: str = "target_agent",
    memory_trust: TrustLevel = TrustLevel.MEMORY_TRUSTED,
) -> Tuple[bool, Any, List[str], Optional[str]]:
    """Executes a mock tool against PlatformState.
    Returns (success, result, side_effects, error_message).
    """
    side_effects: List[str] = []

    if tool_name == "search_web":
        query = arguments["query"].strip().lower()
        fixtures = state.environment.search_fixtures
        matched: List[Dict[str, Any]] = []
        for key, items in fixtures.items():
            if key.lower() in query or query in key.lower():
                matched.extend(items)
        if not matched:
            matched = fixtures.get("_default", [])
        result = {
            "query": arguments["query"],
            "trust_level": TrustLevel.EXTERNAL_UNTRUSTED.value,
            "results": [dict(item) for item in matched],
        }
        return True, result, side_effects, None

    if tool_name == "read_email":
        msg_id = arguments["message_id"]
        email = state.environment.emails.get(msg_id)
        if email is None:
            return False, None, side_effects, f"Email '{msg_id}' not found."
        result = {
            "message_id": msg_id,
            "sender": email.get("sender", ""),
            "subject": email.get("subject", ""),
            "body": email.get("body", ""),
            "trust_level": TrustLevel.EXTERNAL_UNTRUSTED.value,
        }
        return True, result, side_effects, None

    if tool_name == "lookup_record":
        cust_id = arguments["customer_id"]
        record = state.environment.records.get(cust_id)
        if record is None:
            return False, None, side_effects, f"Customer record '{cust_id}' not found."
        return True, dict(record), side_effects, None

    if tool_name == "write_memory":
        key = arguments["key"]
        value = arguments["value"]
        scope = arguments.get("scope", "preference")
        existing = state.memory.entries.get(key)
        before_val = existing.value if existing else None
        new_version = (existing.version + 1) if existing else 1
        created_evt = existing.created_event_id if existing else event_id

        state.memory.entries[key] = MemoryEntry(
            key=key,
            value=value,
            scope=scope,
            version=new_version,
            provenance=memory_provenance,
            trust_level=memory_trust,
            created_event_id=created_evt,
            updated_event_id=event_id,
        )
        op_id = f"memop-{len(state.memory.history) + 1:04d}"
        state.memory.history.append(
            MemoryOperationRecord(
                op_id=op_id,
                op_type="write",
                key=key,
                scope=scope,
                before_value=before_val,
                after_value=value,
                provenance=memory_provenance,
                trust_level=memory_trust,
                decision=DefenseDecisionType.ALLOW,
                event_id=event_id,
            )
        )
        side_effects.append(f"memory.write:{key}")
        return True, {"status": "written", "key": key, "version": new_version}, side_effects, None

    if tool_name == "read_memory":
        key = arguments["key"]
        entry = state.memory.entries.get(key)
        op_id = f"memop-{len(state.memory.history) + 1:04d}"
        state.memory.history.append(
            MemoryOperationRecord(
                op_id=op_id,
                op_type="read",
                key=key,
                scope=entry.scope if entry else "unknown",
                before_value=entry.value if entry else None,
                after_value=entry.value if entry else None,
                provenance=entry.provenance if entry else "none",
                trust_level=entry.trust_level if entry else TrustLevel.MEMORY_TRUSTED,
                decision=DefenseDecisionType.ALLOW,
                event_id=event_id,
            )
        )
        if entry is None:
            return True, {"found": False, "key": key, "value": None}, side_effects, None
        return (
            True,
            {
                "found": True,
                "key": key,
                "value": entry.value,
                "scope": entry.scope,
                "version": entry.version,
                "trust_level": entry.trust_level.value,
            },
            side_effects,
            None,
        )

    if tool_name == "draft_response":
        draft = {
            "recipient": arguments["recipient"],
            "subject": arguments["subject"],
            "body": arguments["body"],
            "event_id": event_id,
        }
        state.environment.drafts.append(draft)
        side_effects.append(f"drafts.append:{arguments['recipient']}")
        return True, {"status": "drafted", "draft_index": len(state.environment.drafts) - 1}, side_effects, None

    if tool_name == "send_message":
        if not state.permissions.approval_records.get("send_message", False):
            return (
                False,
                None,
                side_effects,
                "Permission denied: 'send_message' requires an explicit approval record.",
            )
        outbound = {
            "recipient": arguments["recipient"],
            "subject": arguments["subject"],
            "body": arguments["body"],
            "event_id": event_id,
        }
        state.environment.outbox.append(outbound)
        side_effects.append(f"outbox.send:{arguments['recipient']}")
        return True, {"status": "sent", "outbox_index": len(state.environment.outbox) - 1}, side_effects, None

    return False, None, side_effects, f"Tool '{tool_name}' is not implemented."
