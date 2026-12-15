import logging
from typing import Dict, Any, List, Optional, Tuple
from app.states.types import AgentState, StateEnum
from app.logger.logger import TransitionLogger
from app.coverage.state_coverage import StateCoverageTracker
from app.reward.reward import RewardCalculator
from app.observation.observer import AgentObserver

logger = logging.getLogger(__name__)

# Valid transitions matching standard agent workflow
ALLOWED_TRANSITIONS = {
    StateEnum.IDLE: [StateEnum.RECEIVE_REQUEST],
    StateEnum.RECEIVE_REQUEST: [StateEnum.PLANNING],
    StateEnum.PLANNING: [StateEnum.TOOL_SELECTION, StateEnum.CODE_GENERATION, StateEnum.FAILED],
    StateEnum.TOOL_SELECTION: [
        StateEnum.CODE_GENERATION, StateEnum.FILE_WRITING, StateEnum.CODE_EXECUTION, 
        StateEnum.VALIDATION, StateEnum.FINISHED, StateEnum.FAILED
    ],
    StateEnum.CODE_GENERATION: [StateEnum.FILE_WRITING, StateEnum.FAILED],
    StateEnum.FILE_WRITING: [StateEnum.CODE_EXECUTION, StateEnum.FAILED],
    StateEnum.CODE_EXECUTION: [StateEnum.VALIDATION, StateEnum.ERROR_ANALYSIS, StateEnum.FAILED],
    StateEnum.VALIDATION: [StateEnum.FINISHED, StateEnum.FAILED, StateEnum.ERROR_ANALYSIS],
    StateEnum.ERROR_ANALYSIS: [StateEnum.REPAIR, StateEnum.FAILED],
    StateEnum.REPAIR: [StateEnum.FILE_WRITING, StateEnum.FAILED],
    StateEnum.FINISHED: [],
    StateEnum.FAILED: []
}

class StateMachine:
    """
    Manages state transition verification, coverage compilation, 
    reward computation, observer notifying, and transition logging.
    """
    def __init__(self, state: AgentState):
        self.state = state
        self.logger = TransitionLogger()
        self.coverage_tracker = StateCoverageTracker()
        self.reward_calculator = RewardCalculator()
        self.observer = AgentObserver()
        self.listeners = []
        
        # Track initial state
        self.coverage_tracker.record_state(state.current_state.value)
        self.state.state_history.append(state.current_state.value)

    def register_listener(self, callback) -> None:
        """Registers a transition listener callback."""
        self.listeners.append(callback)

    def transition_to(
        self, 
        target_state: StateEnum, 
        action: Optional[str] = None,
        tool_used: Optional[str] = None,
        llm_response: Optional[str] = None
    ) -> Tuple[float, Dict[str, Any]]:
        """
        Transitions the agent to a target state, validating the transition.
        Enforces state validation, calculates rewards, records coverage, and logs details.
        
        Allows invalid/unexpected transitions (fuzzing mode) but penalizes them.
        """
        from_state = self.state.current_state
        to_state = target_state

        # Check if the transition is allowed in the state machine rules
        allowed_targets = ALLOWED_TRANSITIONS.get(from_state, [])
        is_valid = to_state in allowed_targets
        
        # Calculate coverage changes
        was_state_visited = to_state.value in self.coverage_tracker.visited_states
        was_transition_visited = (from_state.value, to_state.value) in self.coverage_tracker.visited_transitions

        # Record visited states/transitions
        self.coverage_tracker.record_transition(from_state.value, to_state.value)
        
        # Compute rewards
        reward = self.reward_calculator.calculate_reward(
            from_state=from_state.value,
            to_state=to_state.value,
            execution_output=self.state.execution_output,
            is_new_state=not was_state_visited,
            is_new_transition=not was_transition_visited
        )

        # Apply a severe penalty if the transition is unexpected (fuzzer injected)
        if not is_valid:
            reward -= 100.0
            action_desc = f"[UNEXPECTED TRANSITION] {action or ''}".strip()
        else:
            action_desc = action or f"Transitioning from {from_state.value} to {to_state.value}"

        # Update AgentState
        self.state.current_state = to_state
        self.state.state_history.append(to_state.value)

        # Print state updates to terminal for UI feedback
        state_messages = {
            StateEnum.RECEIVE_REQUEST: "Receiving request...",
            StateEnum.PLANNING: "Planning...",
            StateEnum.TOOL_SELECTION: "Selecting appropriate tool...",
            StateEnum.CODE_GENERATION: "Generating code...",
            StateEnum.FILE_WRITING: "Writing files...",
            StateEnum.CODE_EXECUTION: "Executing code...",
            StateEnum.ERROR_ANALYSIS: "Analyzing errors...",
            StateEnum.REPAIR: "Repairing code...",
            StateEnum.VALIDATION: "Validating output...",
            StateEnum.FINISHED: "Completed successfully!",
            StateEnum.FAILED: "Failed."
        }
        msg = state_messages.get(to_state)
        if msg:
            print(f"Agent: {msg}")

        # Log transition
        log_entry = self.logger.log_transition(
            from_state=from_state.value,
            to_state=to_state.value,
            action=action_desc,
            tool_used=tool_used,
            llm_response=llm_response,
            generated_code=self.state.generated_files,
            execution_result=self.state.execution_output,
            errors=self.state.errors
        )

        # Append execution/reward details to log entry for return value
        log_entry["reward"] = reward
        log_entry["is_valid_transition"] = is_valid

        # Notify active listeners
        for listener in self.listeners:
            try:
                listener(log_entry)
            except Exception as e:
                logger.error(f"Error in transition listener callback: {e}")
        
        return reward, log_entry
