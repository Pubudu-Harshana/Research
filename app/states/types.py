from enum import Enum
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field, ConfigDict

class StateEnum(str, Enum):
    IDLE = "IDLE"
    RECEIVE_REQUEST = "RECEIVE_REQUEST"
    PLANNING = "PLANNING"
    TOOL_SELECTION = "TOOL_SELECTION"
    CODE_GENERATION = "CODE_GENERATION"
    FILE_WRITING = "FILE_WRITING"
    CODE_EXECUTION = "CODE_EXECUTION"
    VALIDATION = "VALIDATION"
    ERROR_ANALYSIS = "ERROR_ANALYSIS"
    REPAIR = "REPAIR"
    FINISHED = "FINISHED"
    FAILED = "FAILED"

class AgentState(BaseModel):
    task: str = ""
    plan: List[str] = Field(default_factory=list)
    current_step: int = 0
    generated_files: Dict[str, str] = Field(default_factory=dict)  # filename -> content
    execution_output: Dict[str, Any] = Field(default_factory=dict)  # stdout, stderr, exit_code
    errors: List[str] = Field(default_factory=list)
    repair_attempts: int = 0
    conversation_memory: List[Dict[str, str]] = Field(default_factory=list)  # list of message roles and contents
    state_history: List[str] = Field(default_factory=list)  # list of state names visited
    tool_history: List[Dict[str, Any]] = Field(default_factory=list)  # list of tool executions
    current_state: StateEnum = StateEnum.IDLE
    next_state: Optional[StateEnum] = None

    model_config = ConfigDict(use_enum_values=True)
