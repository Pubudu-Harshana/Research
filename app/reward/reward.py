from typing import Dict, Any
from app.states.types import AgentState, StateEnum

class RewardCalculator:
    """
    Computes rewards/penalties for the coding agent's behavior.
    Used by the reinforcement learning framework to guide state exploration.
    """
    def __init__(self):
        pass

    def calculate_reward(
        self,
        from_state: str,
        to_state: str,
        execution_output: Dict[str, Any],
        is_new_state: bool = False,
        is_new_transition: bool = False
    ) -> float:
        """
        Computes a scalar reward based on current state transitions and code run outcomes.
        """
        reward = 0.0

        # 1. State discovery rewards
        if is_new_state:
            reward += 10.0  # Encourage finding unvisited states
        if is_new_transition:
            reward += 15.0  # Strongly encourage exploring novel transitions

        # 2. Progress and resolution rewards
        if to_state == StateEnum.FINISHED.value:
            reward += 100.0  # Big reward for completing the workflow successfully
            
        if to_state == StateEnum.FAILED.value:
            reward -= 50.0   # Large penalty for complete workflow failure

        # 3. Code Execution & Validation outcomes
        if from_state == StateEnum.CODE_EXECUTION.value:
            exit_code = execution_output.get("exit_code")
            if exit_code == 0:
                reward += 30.0  # Reward for compiling and running code successfully
            elif exit_code is not None:
                # Deduct based on failure
                reward -= 15.0  # Penalty for run/syntax error
                
        # 4. Repair penalties
        if to_state == StateEnum.REPAIR.value:
            reward -= 5.0   # Minor penalty for requiring repair (encourages getting it right first try)

        # 5. Invalid transition detection (fuzzer injected)
        # We can penalize entering failure states or invalid state combinations
        return reward
