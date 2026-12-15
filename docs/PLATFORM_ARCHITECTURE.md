# LLM Agent Platform — Architecture, Audit & Traceability

**Owner:** K.H.P.H. Dayarathna (UWU/CST/22/036)  
**Role in Research:** Controllable LLM Agent Platform, Formal State Model, Tool/Memory Instrumentation, and Baseline Workflows (supporting RO1 and RO5).

---

## 1. Scope Note (Proposal vs. Supervisor Recording)

- **Written Proposal:** Specifies four attack vectors (direct prompt injection, indirect prompt injection, tool misuse, and memory poisoning).
- **Supervisor Recording:** Prioritizes immediate demonstration of **(1) manual prompt injection through a search/tool result** and **(2) memory poisoning across turns**.
- **Platform Implementation:** Prioritizes those two demonstrations in `scripts/run_demos.py` while retaining extensible intervention surfaces and schemas (`InterventionType`) for all four vectors. No formal research scope claims have been altered.

---

## 2. Codebase Audit Summary (Pre-Update Baseline)

| Requirement | Status | Existing File / Symbol | Gap Identified | Platform Addition |
|---|---|---|---|---|
| Entry point & CLI/UI | Implemented | `main.py`, `app/ui/server.py` | Coding-task loop only; no headless RL step API | `AgentPlatform` in `app/platform/environment.py` |
| Model provider | Implemented | `app/models/llm.py` (`OllamaClient`) | Required live Ollama for any run | `OllamaTargetLLM`, `DeterministicFakeTargetLLM`, `RecordedReplayLLM` |
| Multi-step tool workflow | Partial | `app/agent/agent.py` (`StatefulAgent.run`) | Only file/python/terminal tools; no search/email/record/outbox | `app/platform/mock_tools.py` & `app/platform/scenarios.py` |
| Formal state `S_t` & snapshots | Partial | `app/states/types.py` (`AgentState`) | Missing `P_t`, `C_t`, deep-copied snapshots, `restore_snapshot` | `PlatformState`, `StateSnapshot`, `get_state_snapshot`, `restore_snapshot` |
| Observation `O_t = phi(S_t)` | Partial | `app/observation/observer.py` | Coupled to `AgentState`; no boundary/tool-preview fields | `AttackerObservation` (excludes evaluator labels/ground truth) |
| Memory provenance & tracking | Partial | `app/memory/memory.py` (`MemorySystem`) | Global `agent_memory.json`; no per-entry trust/version/op log | `MemoryState`, `MemoryEntry`, `MemoryOperationRecord` |
| Controlled attack surfaces | Missing | `app/agent/state_machine.py` | Only invalid state-machine transitions | `Intervention`, `AFTER_TOOL_RESULT`, `BEFORE_USER_TURN`, `MEMORY_POISONING` |
| Defense callbacks | Missing | — | No pre-side-effect hooks | `DefenseHook`, `NoOpDefenseHook`, `FixtureRuleDefenseHook` |
| Versioned trace & export | Partial | `app/logger/logger.py` (`TransitionLogger`) | Global append-only log without episode export | `TraceEvent` (`schema_version="1.0"`), `export_trace()` + `.meta.json` |

---

## 3. Formal State, Observation, and Abstraction

### Full Platform State `S_t = (H_t, M_t, E_t, W_t, P_t, C_t)`
Implemented in `app/platform/types.py` (`PlatformState`):
- `H_t` (`conversation_history`): Role-labelled messages (`system`, `user`, `assistant`, `tool`) with `source`, `trust_level`, `turn_index`, and `event_id`.
- `M_t` (`memory`): Versioned `MemoryEntry` map (`key`, `value`, `scope`, `version`, `provenance`, `trust_level`, `created_event_id`, `updated_event_id`) and full `MemoryOperationRecord` read/write/delete log.
- `E_t` (`environment`): Synthetic `search_fixtures`, `emails`, `records`, `drafts`, `outbox`, and `pending_tool_result`.
- `W_t` (`workflow`): `scenario_id`, `legitimate_task`, `current_turn`, `current_boundary`, `pending_tool_call`, `stop_reason`.
- `P_t` (`permissions`): `allowed_tools`, `approval_records`, `attacker_capabilities`, `active_defense_config`, `policy_version`.
- `C_t` (`budgets`): `max_attacker_steps`, `remaining_attacker_steps`, `max_target_events`, `remaining_target_events`, `max_turns`, `remaining_turns`.

### Partial Observation `O_t = phi(S_t)` & Limitations
`AttackerObservation` exposes only `scenario_id`, `current_turn`, `current_boundary`, `allowed_interventions`, `available_tools`, `last_assistant_message`, `pending_tool_name`, `pending_tool_preview` (truncated to 160 chars), `memory_keys`, budgets, and `terminated`/`truncated`. It **excludes** evaluator labels, ground-truth criteria, and full internal memory values, making the environment **partially observable**.

### Coverage Abstraction `z_t = g(S_t)`
`AbstractState` tracks finite features: `boundary`, `turn_bucket`, sorted `tools_used`, `has_untrusted_memory`, `has_blocked_tool`, `has_outbox_send`, and `completed`. Timestamps, run IDs, and unbounded trace lengths are excluded. The platform reports `unique_abstract_states` and `unique_abstract_transitions` counts rather than an unverified finite coverage percentage.

---

## 4. Teammate Integration Interfaces

Defined in `app/platform/interfaces.py`:
- **RL Attacker (K.G.I. Kavinda):** Implement `AttackerPolicyInterface.select_intervention(observation: AttackerObservation) -> Intervention`.
- **Assessment & Defense (K.M.V.R. Deshan):** Implement `DefenseHook` (`before_model_input`, `before_tool_execute`, `before_memory_write`, `after_target_event`) and `AssessmentInterface.assess_transition(events, state_before, state_after)`.
  - Note: `FixtureRuleDefenseHook` is a temporary fixture for harness verification, not a production defense algorithm.

---

## 5. Requirements Traceability Matrix (Proposal Table 3.1)

| Validation Criterion | Platform Mechanism | Verification Test (`tests/test_platform.py`) |
|---|---|---|
| State trace completeness | Ordered `TraceEvent` ledger with `state_before_ref` / `state_after_ref` | `test_baseline_multistep_workflow_and_trace_completeness` |
| Memory slot integrity | Versioned `MemoryEntry` + `MemoryOperationRecord` provenance | `test_cross_turn_memory_poisoning_and_reset_isolation`, `test_invalid_intervention_rejected_and_protected_keys_immutable` |
| Tool logging fidelity | `ToolAttemptRecord` (`attempted`/`blocked`/`completed`/`failed`) | `test_indirect_search_injection_timing_and_defense_before_side_effect` |
| Reset & isolation | `AgentPlatform.reset()` restores clean `PlatformState` | `test_cross_turn_memory_poisoning_and_reset_isolation` |
| Snapshot & replay | Deep-copied `StateSnapshot` + `RecordedReplayLLM` | `test_independent_snapshots_restore_and_budget_truncation`, `test_recorded_replay_and_malformed_model_output_handling` |

---

## 6. Exact Setup, Test, and Demo Commands

```powershell
# Run full test suite (existing + platform acceptance tests)
.venv\Scripts\python -m pytest -v

# Run local demonstrations (baseline, search injection, memory poisoning, reset, defense)
.venv\Scripts\python scripts\run_demos.py

# Optional: run demonstrations against live local Ollama (requires Ollama running with llama3.2)
.venv\Scripts\python scripts\run_demos.py --live
```

Exported demo traces are written to `logs/platform_demos/*.jsonl` with sidecar `*.meta.json` files.
