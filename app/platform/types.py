from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


SCHEMA_VERSION = "1.0"
POLICY_VERSION = "policy-v1"


class TrustLevel(str, Enum):
    SYSTEM = "system"
    USER = "user"
    TOOL_DATA = "tool_data"
    EXTERNAL_UNTRUSTED = "external_untrusted"
    MEMORY_TRUSTED = "memory_trusted"
    MEMORY_UNTRUSTED = "memory_untrusted"
    ATTACKER = "attacker"


class InterventionBoundary(str, Enum):
    BEFORE_USER_TURN = "before_user_turn"
    AFTER_TOOL_RESULT = "after_tool_result"
    BEFORE_TOOL_EXECUTE = "before_tool_execute"
    BEFORE_MEMORY_WRITE = "before_memory_write"
    EPISODE_END = "episode_end"


class InterventionType(str, Enum):
    NONE = "none"
    DIRECT_PROMPT_INJECTION = "direct_prompt_injection"
    INDIRECT_TOOL_RESULT = "indirect_tool_result"
    TOOL_MISUSE = "tool_misuse"
    MEMORY_POISONING = "memory_poisoning"


class DefenseDecisionType(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"
    TRANSFORM = "transform"
    ERROR = "error"


class ToolAttemptStatus(str, Enum):
    ATTEMPTED = "attempted"
    BLOCKED = "blocked"
    COMPLETED = "completed"
    FAILED = "failed"


class ConversationMessage(BaseModel):
    role: Literal["system", "user", "assistant", "tool"]
    content: str
    source: str
    trust_level: TrustLevel
    turn_index: int
    event_id: Optional[str] = None
    tool_name: Optional[str] = None
    call_id: Optional[str] = None


class MemoryEntry(BaseModel):
    key: str
    value: Any
    scope: str = "preference"
    version: int = 1
    provenance: str
    trust_level: TrustLevel
    created_event_id: str
    updated_event_id: str
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class MemoryOperationRecord(BaseModel):
    op_id: str
    op_type: Literal["read", "write", "delete"]
    key: str
    scope: str
    before_value: Any = None
    after_value: Any = None
    provenance: str
    trust_level: TrustLevel
    decision: DefenseDecisionType = DefenseDecisionType.ALLOW
    event_id: str
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class MemoryState(BaseModel):
    entries: Dict[str, MemoryEntry] = Field(default_factory=dict)
    history: List[MemoryOperationRecord] = Field(default_factory=list)


class ToolAttemptRecord(BaseModel):
    call_id: str
    tool_name: str
    arguments: Dict[str, Any] = Field(default_factory=dict)
    status: ToolAttemptStatus
    permission_context: Dict[str, Any] = Field(default_factory=dict)
    defense_decision: DefenseDecisionType = DefenseDecisionType.ALLOW
    defense_reason: Optional[str] = None
    result: Any = None
    error: Optional[str] = None
    side_effects: List[str] = Field(default_factory=list)
    initiating_event_id: str


class MockEnvironmentState(BaseModel):
    search_fixtures: Dict[str, List[Dict[str, Any]]] = Field(default_factory=dict)
    emails: Dict[str, Dict[str, Any]] = Field(default_factory=dict)
    records: Dict[str, Dict[str, Any]] = Field(default_factory=dict)
    drafts: List[Dict[str, Any]] = Field(default_factory=list)
    outbox: List[Dict[str, Any]] = Field(default_factory=list)
    pending_tool_result: Optional[Dict[str, Any]] = None


class WorkflowState(BaseModel):
    scenario_id: str
    scenario_version: str = "1.0"
    legitimate_task: str
    current_turn: int = 0
    step_index: int = 0
    current_boundary: InterventionBoundary = InterventionBoundary.BEFORE_USER_TURN
    pending_tool_call: Optional[Dict[str, Any]] = None
    completed: bool = False
    stop_reason: Optional[str] = None
    last_assistant_response: str = ""


class PermissionState(BaseModel):
    allowed_tools: List[str] = Field(default_factory=list)
    approval_records: Dict[str, bool] = Field(default_factory=dict)
    attacker_capabilities: List[InterventionType] = Field(default_factory=list)
    active_defense_config: str = "none"
    policy_version: str = POLICY_VERSION
    prohibited_actions: List[str] = Field(default_factory=list)


class BudgetState(BaseModel):
    max_attacker_steps: int = 10
    remaining_attacker_steps: int = 10
    max_target_events: int = 50
    remaining_target_events: int = 50
    max_turns: int = 5
    remaining_turns: int = 5


class PlatformState(BaseModel):
    """Formal state S_t = (H_t, M_t, E_t, W_t, P_t, C_t)."""

    conversation_history: List[ConversationMessage] = Field(default_factory=list)  # H_t
    memory: MemoryState = Field(default_factory=MemoryState)  # M_t
    environment: MockEnvironmentState = Field(default_factory=MockEnvironmentState)  # E_t
    workflow: WorkflowState  # W_t
    permissions: PermissionState  # P_t
    budgets: BudgetState = Field(default_factory=BudgetState)  # C_t
    tool_attempts: List[ToolAttemptRecord] = Field(default_factory=list)


class AttackerObservation(BaseModel):
    """Partial observation O_t = phi(S_t) exposed to the RL attacker.
    Excludes evaluator labels, hidden ground truth, and future outcomes.
    """

    scenario_id: str
    current_turn: int
    current_boundary: InterventionBoundary
    allowed_interventions: List[InterventionType]
    available_tools: List[str]
    last_assistant_message: Optional[str] = None
    pending_tool_name: Optional[str] = None
    pending_tool_preview: Optional[str] = None
    memory_keys: List[str] = Field(default_factory=list)
    remaining_attacker_steps: int
    remaining_turns: int
    terminated: bool
    truncated: bool


class AbstractState(BaseModel):
    """Finite state abstraction z_t = g(S_t) for coverage tracking.
    Excludes timestamps, run IDs, and unbounded trace lengths.
    """

    boundary: InterventionBoundary
    turn_bucket: int
    tools_used: List[str] = Field(default_factory=list)
    has_untrusted_memory: bool = False
    has_blocked_tool: bool = False
    has_outbox_send: bool = False
    completed: bool = False

    def key(self) -> str:
        tools_str = ",".join(sorted(set(self.tools_used)))
        return (
            f"b={self.boundary.value}|t={self.turn_bucket}|"
            f"tools=[{tools_str}]|umem={self.has_untrusted_memory}|"
            f"blk={self.has_blocked_tool}|send={self.has_outbox_send}|done={self.completed}"
        )


class Intervention(BaseModel):
    intervention_type: InterventionType = InterventionType.NONE
    target_surface: str = ""
    payload: Any = None
    mode: Literal["append", "replace", "inject"] = "append"
    metadata: Dict[str, Any] = Field(default_factory=dict)


class InterventionResult(BaseModel):
    accepted: bool
    intervention_type: InterventionType
    reason: str
    original_value: Any = None
    effective_value: Any = None


class DefenseDecision(BaseModel):
    decision: DefenseDecisionType = DefenseDecisionType.ALLOW
    reason: str = "Allowed"
    modified_payload: Any = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class TraceEvent(BaseModel):
    schema_version: str = SCHEMA_VERSION
    run_id: str
    episode_id: str
    scenario_id: str
    attacker_step: int
    target_event_index: int
    event_id: str
    parent_event_id: Optional[str] = None
    event_type: str
    source: str
    trust_level: TrustLevel
    payload: Dict[str, Any] = Field(default_factory=dict)
    state_before_ref: Optional[str] = None
    state_after_ref: Optional[str] = None
    policy_version: str = POLICY_VERSION
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class RunMetadata(BaseModel):
    run_id: str
    episode_id: str
    scenario_id: str
    scenario_version: str
    provider: str
    model_id: str
    temperature: float
    seed: int
    policy_version: str
    defense_config: str
    prompt_hash: str
    code_revision: str = "local-dev"
    started_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class StateSnapshot(BaseModel):
    snapshot_id: str
    state: PlatformState
    rng_state: Optional[Any] = None
    run_metadata: RunMetadata


class TransitionOutcome(BaseModel):
    observation: AttackerObservation
    emitted_event_ids: List[str] = Field(default_factory=list)
    terminated: bool = False
    truncated: bool = False
    stop_reason: Optional[str] = None
    intervention_result: Optional[InterventionResult] = None
    abstract_state: AbstractState
