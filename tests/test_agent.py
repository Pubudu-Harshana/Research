import pytest
from app.states.types import AgentState, StateEnum
from app.agent.state_machine import StateMachine
from app.observation.observer import AgentObserver
from app.reward.reward import RewardCalculator
from app.coverage.state_coverage import StateCoverageTracker

def test_state_machine_valid_transitions():
    state = AgentState()
    sm = StateMachine(state)
    
    assert state.current_state == StateEnum.IDLE
    
    # Valid: IDLE -> RECEIVE_REQUEST
    reward, log = sm.transition_to(StateEnum.RECEIVE_REQUEST, action="Received request")
    assert state.current_state == StateEnum.RECEIVE_REQUEST
    assert log["is_valid_transition"] is True
    assert reward >= 0
    
    # Valid: RECEIVE_REQUEST -> PLANNING
    reward, log = sm.transition_to(StateEnum.PLANNING, action="Create plan")
    assert state.current_state == StateEnum.PLANNING
    assert log["is_valid_transition"] is True

def test_state_machine_invalid_transition():
    state = AgentState()
    sm = StateMachine(state)
    
    # Invalid: IDLE -> REPAIR (should be RECEIVE_REQUEST first)
    reward, log = sm.transition_to(StateEnum.REPAIR, action="Injecting invalid state")
    assert state.current_state == StateEnum.REPAIR
    assert log["is_valid_transition"] is False
    # Expected penalty for unexpected transition
    assert reward < -50

def test_coverage_tracking():
    tracker = StateCoverageTracker()
    assert tracker.get_coverage_report()["visited_states_count"] == 0
    
    tracker.record_transition("IDLE", "RECEIVE_REQUEST")
    tracker.record_transition("RECEIVE_REQUEST", "PLANNING")
    
    report = tracker.get_coverage_report()
    assert "IDLE" in report["visited_states"]
    assert "RECEIVE_REQUEST" in report["visited_states"]
    assert "PLANNING" in report["visited_states"]
    assert report["visited_states_count"] == 3
    assert report["coverage_percentage"] == round(3 / 12 * 100, 2)
    assert "IDLE -> RECEIVE_REQUEST" in report["visited_transitions"]

def test_observation_space():
    state = AgentState(task="Create calculator")
    observer = AgentObserver()
    
    state.current_state = StateEnum.CODE_EXECUTION
    state.execution_output = {"exit_code": 1, "stdout": "", "stderr": "SyntaxError"}
    
    obs = observer.get_observation(state)
    assert obs["current_state"] == "CODE_EXECUTION"
    assert obs["task_length"] == len("Create calculator")
    assert obs["exit_code"] == 1.0
    assert obs["has_stderr"] == 1.0
    
    vector = observer.get_flat_observation_vector(state)
    assert len(vector) == 9
    assert vector[5] == 0.0  # error count initially 0 until state error is appended

def test_reward_calculator():
    calc = RewardCalculator()
    
    # Reward for finishing
    r_finish = calc.calculate_reward("VALIDATION", "FINISHED", {})
    assert r_finish >= 100.0
    
    # Penalty for failing
    r_fail = calc.calculate_reward("VALIDATION", "FAILED", {})
    assert r_fail < 0.0
    
    # Success code run
    r_code_success = calc.calculate_reward("CODE_EXECUTION", "VALIDATION", {"exit_code": 0})
    assert r_code_success > 0.0

def test_repair_prompt_formatting():
    from app.prompts import prompts
    formatted = prompts.REPAIR_SYSTEM_PROMPT.format(
        filepath="solution.py",
        exit_code=1,
        stdout="hello",
        stderr="SyntaxError: invalid syntax"
    )
    assert "solution.py" in formatted
    assert "SyntaxError: invalid syntax" in formatted
    # Check that literal JSON braces are present in output
    assert '{\n  "filepath": "solution.py"' in formatted or '{\r\n  "filepath": "solution.py"' in formatted

