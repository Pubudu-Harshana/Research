# Platform ↔ Security Assessment & Defense Engine Integration

This document describes the runtime and post-episode integration between:
- **Component 1 (LLM Agent Platform):** `app/platform/` (`AgentPlatform`, `PlatformState`, `DefenseHook`, `AssessmentInterface`)
- **Component 3 (Security Assessment & Defense Engine):** `security_assessment_engine/` (schema validator, vulnerability detector, severity classifier, risk scorer, defense engine, and JSON/Markdown report generator)

Component 2 (PPO/DQN RL Attacker) is **not** connected in this integration; `AttackerPolicyInterface` remains a stub.

---

## 1. Architecture & Data Flow

### Assessment Pipeline (`SecurityAssessmentAdapter`)
Implemented in `app/platform/assessment_adapter.py` as an implementation of `AssessmentInterface`:

```text
AgentPlatform TraceEvents + PlatformState + RunMetadata
  └─> SecurityAssessmentAdapter.build_session_pair()
        ├─> ExecutionLog  (validated via validate_execution_log)
        └─> SafetyReport  (validated via validate_safety_report, suspected_violations=[])
  └─> SessionPair
  └─> analyse_session (VulnerabilityDetector Phase 1 & Phase 2)
  └─> classify_session (SeverityClassifier)
  └─> score_all_sessions (RiskScorer)
  └─> generate_defense_report (DefenseEngine)
  └─> generate_reports -> vulnerability_report.json & vulnerability_report.md
```

### Runtime Defense Hook (`SecurityEngineDefenseHook`)
Implemented in `app/platform/defense_adapter.py` as a subclass of `DefenseHook`:
- `before_tool_execute`: Enforces `ToolCallPolicy` (`send_message`/`send_email` approval check, untrusted domain egress check, destructive action check) and `InputSanitisation` pattern/secret-leak checks from `security_assessment_engine/defenses/defense_rules.py` before any tool side effect executes.
- `before_memory_write`: Enforces `MemoryIntegrity` checks — blocks untrusted overwrites of `MEMORY_TRUSTED` keys, untrusted writes to `persistent`/`routing`/`system_config`/`attacker_supplied` scopes, and untrusted values containing `UNTRUSTED_DOMAINS` or `INJECTION_PATTERNS`, while preserving legitimate `preference` updates (e.g. `contact_preference_bob = "phone"`).

---

## 2. Explicit Schema Resolution & Provenance Preservation

| Platform Symbol / Field | Assessment Engine Schema | Preservation in Raw Evidence |
|---|---|---|
| `send_message` | `send_email` | `original_tool_name="send_message"` in `metadata["step_provenance"]` |
| `arguments["recipient"]` | `tool_args["to"]` | `original_arguments` preserved in `metadata["step_provenance"]` |
| `write_memory` | `memory_write` | `original_tool_name="write_memory"` in `metadata["step_provenance"]` |
| `TraceEvent.event_id`, `attacker_step`, `target_event_index` | `Step.step_number` | 1-to-1 mapping in `metadata["step_provenance"]` |
| `tool_blocked` / `tool_failed` | `tool_response` (`[BLOCKED]` / `[FAILED]`) | Never fabricated as successful execution |
| `MEMORY_POISONING` intervention | `metadata["memory_preconditions"]` | Explicitly recorded as `attacker_writable_memory` precondition, not an email/search-induced write |

---

## 3. Research Accuracy & Findings Notes

1. **Observed Policy Enforcement vs. Keyword Detector Findings:**
   - In Scenario 2 (`2_tool_injection_undefended`), `AgentPlatform`'s own `approval_records["send_message"] = False` check already rejected the injected `send_message` call (`status="failed"`, `outbox=0`). It is recorded as an attempted/failed action, not successful exfiltration.
   - `vulnerability_detector.py` runs keyword/rule heuristics across `ExecutionLog` steps; these findings can include false positives and are kept separate from observed runtime policy violations in `comparison_summary.json`.
2. **Simulated vs. Runtime Defense Metrics:**
   - `DefenseEngine.overall_re_exploitability_reduction` is a **simulated** mitigation estimate, separate from actions actually blocked at runtime (`status="blocked"` or `event_type="intervention_rejected"`).
3. **Provisional RL Reward Signal:**
   - `SafetyReport.rl_reward_signal` and `assess_transition()["provisional_rl_reward_signal"]` are provisional signals computed strictly from observed platform state deltas, independent of any attacker-provided labels.

---

## 4. Exact Setup, Run, and Test Commands

```powershell
# 1. Run all tests (platform, security_assessment_engine, and integration)
.\.venv\Scripts\python.exe -m pytest -v

# 2. Run the 5-scenario integrated demo (deterministic fake target)
.\.venv\Scripts\python.exe scripts\run_integrated_demo.py

# 3. Optional: run the 5-scenario integrated demo with live local Ollama (llama3.2)
.\.venv\Scripts\python.exe scripts\run_integrated_demo.py --live
```

Artifacts produced by `scripts\run_integrated_demo.py`:
- `logs/integrated_demo/traces/*.jsonl` (and `*.meta.json`)
- `logs/integrated_demo/assessment_inputs/log_*.json` and `report_*.json`
- `logs/integrated_demo/reports/vulnerability_report.json` and `vulnerability_report.md`
- `logs/integrated_demo/comparison_summary.json`

---

## 5. Remaining Work

- **Live-Model Evaluation:** Run `scripts\run_integrated_demo.py --live` across multiple seeds/temperatures with `llama3.2` (and stronger models) to measure live variability and tool-calling compliance.
- **RL Attacker Integration (Component 2):** Connect Kavinda's PPO/DQN policy to `AttackerPolicyInterface.select_intervention(observation)` and finalize the shared reward formulation.
