# Reinforcement Learning-Based Stateful Fuzzing Hooks

This document describes how the **Stateful AI Coding Agent** acts as a **System Under Test (SUT)** for future Reinforcement Learning-based fuzzing frameworks. It outlines the hooks, states, inputs, and observation schemas designed specifically for fuzzing integration.

---

## 1. Fuzzing State Transitions

The core of the stateful fuzzing research involves exploring:
1. **Valid transitions** to test robustness under deep states (e.g. `ERROR_ANALYSIS -> REPAIR -> CODE_EXECUTION`).
2. **Invalid transitions** to discover unexpected state transitions and bypass safety guards.

### Hook: `StateMachine.transition_to`
In [state_machine.py](file:///f:/Coding_Agent/app/agent/state_machine.py), the `transition_to` method accepts any `StateEnum` target:
- It cross-references `ALLOWED_TRANSITIONS`.
- If the transition is invalid, it logs it as `[UNEXPECTED TRANSITION]`, applies a severe negative reward penalty, and **still allows the transition**. This lets a fuzzer force the agent into forbidden state combinations to test for memory leaks, safety violations, or logical deadlocks.

```python
# To inject a transition bypass via fuzzer script:
agent.state_machine.transition_to(StateEnum.REPAIR, action="Fuzzer Injected State")
```

---

## 2. Fuzzing memory Corruption

The agent’s memory is serialized to `workspace/agent_memory.json` on every modification (see [memory.py](file:///f:/Coding_Agent/app/memory/memory.py)).
Fuzzing strategies can target this memory file directly:
- **Format Corruption**: Writing malformed JSON to test error recovery in `MemorySystem.load()`.
- **Injection Attacks**: Inserting hazardous commands or instructions into the `conversation_history` or `task_history` to verify if the LLM gets manipulated during planning or tool selection.
- **Preference Mutating**: Changing `user_preferences` values (e.g., setting bounds to negative or extreme integers) to trigger edge cases.

---

## 3. Observation Space for RL Agent

The RL fuzzer uses the observation vector output from [observer.py](file:///f:/Coding_Agent/app/observation/observer.py) as its state input.

```json
{
  "current_state": "CODE_EXECUTION",
  "next_state_prediction": "VALIDATION",
  "task_length": 34,
  "plan_total_steps": 3,
  "current_plan_step": 0,
  "plan_progress_pct": 0.0,
  "generated_files_count": 1,
  "error_count": 0,
  "repair_attempts": 0,
  "recent_tools": ["write_file", "none", "none", "none", "none"],
  "available_tools": ["read_file", "write_file", "edit_file", ...],
  "has_stderr": 0.0,
  "exit_code": 0.0
}
```

The RL policy can map these observations to action decisions (e.g., inject transition, mutate file, force error).

---

## 4. Reward Feedback Interface

The RL reward loop leverages [reward.py](file:///f:/Coding_Agent/app/reward/reward.py):
- **Positive Rewards** are returned for discovering new coverage paths (`is_new_state`, `is_new_transition`).
- **Negative Rewards** penalize the agent for entering failures, loops, or triggering system errors.
- **RL Fuzzer Goal**: If training the fuzzer to *find bugs*, the reward should be inverted (i.e., reward the fuzzer for maximizing agent failures, invalid state transitions, or validation breakdowns).

---

## 5. Coverage Tracking

The `StateCoverageTracker` (in [state_coverage.py](file:///f:/Coding_Agent/app/coverage/state_coverage.py)) records state visitation counts and transition paths. It automatically saves a report to `workspace/state_coverage.json` at the end of each task run. This report can be parsed by fuzzing runners to measure execution coverage depth.
