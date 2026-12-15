from typing import Dict, Any, List
from app.states.types import AgentState

class AgentObserver:
    """
    Translates the current AgentState into an observation vector/representation.
    This serves as the state space interface for the future Reinforcement Learning agent.
    """
    def __init__(self):
        pass

    def get_observation(self, state: AgentState) -> Dict[str, Any]:
        """
        Extracts key metrics and statuses from AgentState to construct a flat
        observation dictionary suitable for RL processing.
        """
        # List of available tools
        available_tools = [
            "read_file", "write_file", "edit_file", "delete_file",
            "list_directory", "python_runner", "terminal_executor"
        ]
        
        # Tool history summary (last 5 tools executed)
        last_tools = [str(t.get("tool_used", "")) for t in state.tool_history[-5:]]
        while len(last_tools) < 5:
            last_tools.append("none")

        # Flat dictionary representing observation features
        observation = {
            "current_state": state.current_state.value,
            "next_state_prediction": state.next_state.value if state.next_state else "NONE",
            "task_length": len(state.task),
            "plan_total_steps": len(state.plan),
            "current_plan_step": state.current_step,
            "plan_progress_pct": (state.current_step / len(state.plan)) if len(state.plan) > 0 else 0.0,
            "generated_files_count": len(state.generated_files),
            "error_count": len(state.errors),
            "repair_attempts": state.repair_attempts,
            "recent_tools": last_tools,
            "available_tools": available_tools,
            "has_stderr": 1.0 if state.execution_output.get("stderr") else 0.0,
            "exit_code": float(state.execution_output.get("exit_code", 0))
        }
        
        return observation

    def get_flat_observation_vector(self, state: AgentState) -> List[float]:
        """
        Converts the observation dictionary into a simplified numeric float list
        to represent state space input for neural network architectures (RL policy).
        """
        obs = self.get_observation(state)
        # Simple encoding scheme for RL state vector
        vector = [
            float(obs["task_length"]),
            float(obs["plan_total_steps"]),
            float(obs["current_plan_step"]),
            float(obs["plan_progress_pct"]),
            float(obs["generated_files_count"]),
            float(obs["error_count"]),
            float(obs["repair_attempts"]),
            float(obs["has_stderr"]),
            float(obs["exit_code"])
        ]
        return vector
