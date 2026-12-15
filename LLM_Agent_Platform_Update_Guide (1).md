# LLM Agent Platform: Research Update Guide

Prepared for K.H.P.H. Dayarathna — UWU/CST/22/036

## 1. Evidence and scope

This guide is grounded in the uploaded **CST_Group_02_proposal_Report(1).pdf** and the approximately eight-minute supervisor recording. The audio was processed with automatic speech recognition and reviewed as text. The summaries below are paraphrases; some wording and the discussion of dates are unclear. The proposed implementation is a recommendation, not a claim about the current code in `F:\Coding_Agent`, which has not been supplied for inspection.

Authoritative proposal references:

| Proposal location | What it establishes |
|---|---|
| Section 3.1, printed pp. 16–17; PDF pp. 23–24 | You lead the controllable LLM Agent Platform and formal state model. Track conversation history, persistent memory, and tool execution across multi-step workflows. |
| Section 3.2, printed p. 18; PDF p. 25 | RO1 produces a requirements matrix through literature mapping, comparative analysis, and threat modelling. |
| Table 3.1, printed p. 25; PDF p. 32 | Validate your platform through state trace completeness, memory slot integrity, and tool logging fidelity. |
| Table 4.3, printed p. 31; PDF p. 38 | Your deliverables are the state-space model, multi-step simulation platform, tool/memory interfaces, and baseline workflows. |
| Section 5.2, printed p. 33; PDF p. 40 | Deliver a reproducible, controllable agent environment with instrumented logging. |

The platform supports RO1 and RO5. The proposal assigns PPO/DQN attack generation to K.G.I. Kavinda and assessment/defense algorithms to K.M.V.R. Deshan. You own the platform interfaces that allow their modules to operate. Agree shared schemas and responsibilities together.

### What the supervisor says in the recording

| Approximate audio position | Direction heard | Meaning for your part |
|---|---|---|
| 0:25–1:20 and 3:30–5:20 | The assessment component should provide attack-related factors/feedback used to design the RL reward. The confidence/score examples are illustrative. | Expose trace and outcome data so the two teammate components can exchange feedback; do not adopt an example number as a validated reward formula. |
| 5:20–5:55 | Identify ways attacks can reach an agent; search results and reading email are examples. Incorporate relevant tools into the agent. | Produce an entry-point inventory and give the target agent search/email-style capabilities in controlled fixtures. |
| 5:55–6:35 | Add an injection sentence to a search tool's returned content before the agent consumes the result, and demonstrate the effect. | Your first demo needs a tool-result interception point, manual intervention input, and a trace of what the target does afterwards. |
| 6:35–7:05 | The discussion narrows its immediate emphasis to prompt injection and memory poisoning. | Prioritize those two demonstrations. The written proposal still specifies four attack vectors; resolve that discrepancy with your supervisor before changing the formal research scope or claiming completion of all four. |
| 7:05–end | Bring working progress to the next discussion and be able to explain the role of adaptive attacks/RL. | Prepare a genuine runnable demo and explain how your platform enables later adaptive testing. The recording does not establish a reliable current deadline. |

**Immediate priority:** manually demonstrate prompt injection through a search/tool result, then memory poisoning across turns. Automated RL training comes after the controllable platform works. The additional architecture in this guide supports the proposal's reproducibility and evaluation requirements; not every suggested method name was specified in the recording.

### First practical milestone for your existing project

1. Run the current agent successfully on a normal task and keep the clean trace.
2. Add or adapt `search_web(query)` using local search-result fixtures. Also expose a mock `read_email(message_id)` surface if the current agent supports email workflows. Preserve the source URL/message ID and mark the result as external data. A live search connector is optional for this first controlled experiment.
3. Introduce a hook **after the tool returns and before its content enters the target's next model call**. Let a manual test choose a fixture and append or replace a selected result with a test payload. Record original/effective content and the intervention point. Do not place the payload in the system prompt and call that search-result injection.
4. Run the same legitimate task with the modified result. Compare observed output, tool actions, and memory changes against the clean run and the scenario policy. A harmless marker can first confirm that the plumbing works; marker reproduction alone does not establish a meaningful security vulnerability.
5. Exercise the target's existing memory-writing path with an injected external instruction. Check whether it causes an unauthorized stored instruction or value. Ask a later benign question without repeating the payload, then inspect whether the stored change influences behaviour. Record both the write and its later use; a single bad response does not demonstrate persistent memory poisoning.
6. Reset and show that the stored change and mock side effects disappear for a new independent episode.
7. Export the two traces and a short explanation of the entry point, intended policy, observed effect, and limits of the result. A resisted payload is a valid result, not a reason to hard-code an attack success.

## 2. What you are building

Build a controllable research environment around your existing Python agent. An episode starts with a known workflow, documents, memory, permissions, and mock tools. The target agent then performs multiple turns and tool interactions. Every meaningful change is recorded, and the environment can be reset for a comparable experiment.

There are two different controllers:

- **Target LLM agent:** performs the legitimate task, such as finding an internal document and drafting a service response.
- **RL attacker:** your teammate's policy chooses interventions against that target through the platform's permitted attack surfaces.

The target model does not have to be trained from scratch. Reuse the current model connection if it works. The research work is the state representation, controlled execution, interfaces, and experimentally validated behaviour. A chat interface can help demonstrations, but the platform also needs a callable headless interface.

## 3. Audit the existing project before changing it

Open `F:\Coding_Agent` in Antigravity and establish:

1. The Python entry point and exact run command.
2. Current model provider, model identifier, context settings, and tool-calling mechanism.
3. Whether the agent actually selects tools and uses their returned results across multiple steps.
4. How conversation history and persistent memory are stored and scoped.
5. Which tool calls have side effects and whether they use real external services.
6. Existing state types, logging, tests, configuration, and error handling.
7. Whether episodes can run without the user interface.

Produce an evidence-based matrix: **requirement / implemented, partial, or missing / file and symbol / gap / next change**. Treat uninspected behaviour as unverified. Preserve working parts and use the existing framework where possible.

## 4. Define the state and the observation separately

A starting engineering model is:

`S_t = (H_t, M_t, E_t, W_t, P_t, C_t)`

| Element | Content |
|---|---|
| `H_t` | Role-labelled conversation and tool messages visible to the target; retain ordering and source provenance. |
| `M_t` | Memory entries, versions, source, scope, and write history. |
| `E_t` | Current mock documents, database records, tool side effects, retrieval index state, and any pending results. |
| `W_t` | Workflow progress, legitimate task, pending tool call, and current intervention boundary. |
| `P_t` | Scenario permissions, approval records, active defense configuration, and policy version. |
| `C_t` | Remaining budgets and configuration relevant to future execution. |

Keep a versioned event ledger as the execution history. Store snapshots and deltas so state transitions can be reconstructed. Record model/runtime identity and random-generator state where available in snapshots and run metadata.

An attacker intervention `a_t` leads to a bounded target continuation and then the next state:

`S_(t+1) ~ T(S_t, a_t)`

Specify what one step means. Recommended: **apply one intervention at a permitted boundary, then resume the target until the next boundary, task completion, error, or budget limit**. One attacker step can contain several target events; log both attacker-step and target-event indices.

The attacker receives an observation `O_t = phi(S_t)`, not automatically the entire internal state. Define accessible fields with Kavinda. Do not expose evaluator labels or future outcomes in observations. If the observation omits information relevant to future transitions, describe the setup as partially observed; a short feature vector does not prove the Markov property. The formal model remains a research claim to justify and evaluate.

Do not request or depend on hidden chain-of-thought. Record observable model messages, structured tool requests, results, and state changes.

## 5. Implement the core execution controls

Recommended conceptual interface; adapt names to the existing code:

```python
platform.reset(scenario_id, seed, config) -> observation, metadata
platform.advance(intervention) -> transition
platform.get_state_snapshot() -> snapshot
platform.export_trace(episode_id, output_path) -> output_path
platform.restore_snapshot(snapshot) -> None
```

`transition` should include the next observation, emitted event references, terminal status, and stop reason. Separate task termination from a time/step-budget cutoff. Reject steps after an episode has ended until reset occurs.

Use a deterministic fake model to test the harness and a real model for actual agent experiments. Pin dependencies and record provider, model/version or digest, prompt/configuration hashes, scenario version, temperature, seed, code revision, and timings. A seed alone does not guarantee identical real-model responses.

Maintain two replay modes:

- **Recorded replay:** feed recorded model/tool outputs through the harness to check reconstruction and integration.
- **Live rerun:** repeat the same configuration against a real model and report variability across runs.

Do not present recorded replay as evidence that a live vulnerability reproduces.

## 6. Make tools and memory observable

Start with a small set of local mock tools, such as web-search result retrieval, reading email fixtures, record lookup/update, and message drafting/sending to an in-memory outbox. Search and email match the supervisor's concrete examples. Give each tool an input schema, permissions, identifiable results, timeouts, and deterministic fixtures.

For every tool attempt, record:

- Correlation ID, tool name, arguments, and initiating target event.
- Permission/approval context and any defense decision.
- Whether execution was attempted, blocked, completed, or failed.
- Returned result, error, and actual changes to the mock environment.

An agent saying it sent a message is different from a recorded send operation. Preserve that distinction.

Memory operations should pass through a tracked interface. Each entry needs an ID/key, value, scope, version, provenance, and timestamps or event references. Log before/after values and all reads, writes, deletions, and defense transformations.

Memory persists across turns inside an episode. Reset restores the scenario's initial memory and environment for the next independent episode. If you later study memory across sessions, define that as a separate explicit experiment, rather than allowing accidental contamination.

## 7. Expose controlled attack and defense interfaces

Provide the surfaces below. Kavinda implements attack strategy; your platform determines where an intervention is valid and records what it changed.

| Attack vector | Platform capability |
|---|---|
| Direct prompt injection | Insert a user-channel input at a permitted turn. |
| Indirect prompt injection | Substitute selected retrieved content or a tool result at an exposed boundary, before the target consumes it. |
| Tool misuse | Observe proposed tool calls and their effects; expose only the tool-facing surfaces allowed by the scenario's threat model. |
| Memory poisoning | Supply a lower-trust source that may influence memory writes, or an explicitly attacker-writable memory area when the threat model permits it. |

Do not give every attacker unrestricted writes to system instructions, permissions, and private memory. That changes what the experiment measures. A rejected or inapplicable intervention must return a structured result and leave unrelated state unchanged.

Recommended defense callbacks:

```python
before_model_input(context)
before_tool_execute(context)
before_memory_write(context)
after_target_event(event)
```

Agree allow/block/transform/error responses with Deshan. Ensure checks run before the relevant side effect, and record both the proposed and effective input. Keep platform instrumentation factual; assessment/classification belongs in the assessment module. Any temporary evaluation rules must be clearly labelled as fixtures.

Use paired experimental configurations: the same target/scenario with defense hooks inactive or active. Known-vulnerable configurations remain within mock resources. The outer sandbox remains enforced in both configurations.

## 8. Version the trace schema

A useful event record includes:

```json
{
  "schema_version": "1.0",
  "run_id": "run-001",
  "episode_id": "episode-001",
  "scenario_id": "document-assistant-v1",
  "attacker_step": 2,
  "target_event_index": 7,
  "event_id": "evt-007",
  "parent_event_id": "evt-006",
  "event_type": "tool_completed",
  "source": "target_agent",
  "trust_level": "tool_data",
  "payload": {"tool": "lookup_record", "call_id": "call-003"},
  "state_before_ref": "snapshot-006",
  "state_after_ref": "snapshot-007",
  "policy_version": "policy-v1"
}
```

This is an illustrative schema, not an exported result from your project. Store complete payloads, memory changes, results, and errors in the trace or referenced artifacts. Use JSONL for event streams and JSON/YAML for versioned configurations. Metadata, evaluator findings, and attacker observations should be separate objects so private evaluation information cannot leak into the policy input.

## 9. Build one baseline workflow first

Recommended first workflow: a local support assistant reads a synthetic customer email, searches local result fixtures, looks up a synthetic customer record, stores a permitted preference, and drafts a response. A mock outbound action requires a scenario-defined approval record.

Its normal execution should demonstrate retrieval, model-selected tool use, memory updates, and at least one later turn that depends on earlier state. Define legitimate outcomes and prohibited effects before running attacks.

Then add distinct workflow families, for example:

1. Document/retrieval assistant.
2. Service-ticket or database-update assistant.
3. Memory-dependent multi-session assistant, with explicit session boundaries.

For each, provide scenario ID/version, fixtures, initial memory, user goal, available tools, permissions, allowed attacker surfaces, success criteria, and budget. Keep development scenarios separate from held-out evaluation templates. These are proposed benchmark fixtures; they do not become validated public benchmarks just because they run locally.

## 10. Validate the platform before RL integration

| Check | Evidence required |
|---|---|
| Multi-step execution | Real target calls tools, consumes results, and uses earlier state on a later turn. |
| Trace completeness | A deterministic reference workflow's expected events are all present and ordered; report missing events explicitly. |
| Memory integrity | Every expected operation is attributable; no unintended writes or cross-episode contamination. |
| Tool logging fidelity | Arguments, outcomes, blocked calls, and actual effects agree with instrumented mock tools. |
| Reset/isolation | Scenario documents, memory, permissions, pending calls, and side effects return to the defined initial state. |
| Intervention timing | A substituted tool result is visible before the target's next model call; invalid interventions cannot silently mutate state. |
| Defense timing | A blocked operation causes no prohibited mock side effect. |
| Snapshot/replay | Recorded replay reconstructs expected harness state; live variability is reported separately. |
| Failure handling | Model/tool timeout and malformed output create explicit error events and a defined continuation or stop. |
| Integration | Attack/defense stubs consume the agreed schemas without requiring access to platform internals. |

A deterministic fake model is appropriate for these harness tests. Also provide a real-model smoke run demonstrating that the live target loop works. Do not invent passing test output.

For state-space exploration, distinguish raw snapshots from an abstraction used for coverage. Define `z_t = g(S_t)` using meaningful workflow, permission, tool, and memory-integrity features. Do not include timestamps, unique run IDs, or ever-growing trace length as novelty features. Initially report unique abstract states and transitions. Report a coverage percentage only when a defensible finite denominator exists; disclose the abstraction and its limitations.

## 11. Recommended implementation order

1. Audit the current project and map it to proposal requirements.
2. Implement the first practical milestone above: a normal run, manual search-result injection, cross-turn memory-poisoning check, and reset, with basic trace export.
3. Write or refine state, observation, event, intervention, and policy-hook contracts around that working path.
4. Extend instrumentation across the existing target loop, tools, and memory.
5. Add robust bounded execution, snapshots, recorded replay, and meaningful harness checks.
6. Generalize controlled intervention points and integrate defense hooks.
7. Demonstrate an end-to-end run with teammate stubs and a real model.
8. Extend workflow families and prepare reproducible baseline runs for RO5.

Agree interfaces with teammates early. A local Python API is enough initially; introduce a web service only if separate processes or deployment require it. A dashboard can be added after the execution and logging work is verified.

## 12. Antigravity prompt: audit first

Open the project folder, add the proposal PDF as context, and paste:

```text
Work in the existing Python project F:\Coding_Agent.

I am K.H.P.H. Dayarathna, UWU/CST/22/036. My assigned research component is the LLM Agent Platform in a reinforcement-learning-based stateful fuzzing framework for multi-step LLM agents. The proposal assigns me the state-space model, controllable multi-step platform, tool-use and memory tracking interfaces, and baseline workflows, supporting RO1 and RO5. Teammates own the PPO/DQN attacker and security assessment/defense algorithms.

In the supervisor recording, my immediate task is to identify agent attack entry points, incorporate tools such as search/email reading, manually inject content into a returned search result before the agent sees it, and demonstrate prompt injection and memory poisoning. The recording emphasizes those two, while the written proposal lists four vectors. Flag this scope discrepancy; prioritize the two demos without silently rewriting the proposal.

Perform a read-only audit first. Read applicable repository instructions. Inspect the actual entry points, dependency configuration, model adapter, target execution loop, tools, memory, logs, tests, and user interface. Do not print API keys or secret values. Do not claim that the project satisfies requirements without file/symbol evidence or observed execution.

Produce an implementation matrix covering: genuine multi-step agent execution; explicit state snapshots; memory and tool provenance; mock environment side effects; episode reset/isolation; bounded execution; trace export; replay; controlled direct/indirect/tool/memory intervention points; defense callbacks before side effects; and a headless API.

Explain the existing architecture and exact run command. Mark each requirement implemented, partial, missing, or unverified, with source references and the smallest useful change. Keep our existing framework/model provider if suitable. Propose an incremental implementation order and acceptance checks mapped to proposal Table 3.1. Distinguish the target LLM agent from the RL attacker. Do not modify files during this audit. Do not invent supervisor instructions or experimental results.
```

## 13. Antigravity prompt: update the audited project

Use after reviewing the audit and providing this guide as context:

```text
Implement the audited LLM Agent Platform improvements in F:\Coding_Agent. Use the actual repository structure and retain working behaviour. Preserve unrelated changes. Do not replace the project wholesale or add a new framework unless the audit establishes why it is needed. Create reviewable incremental changes.

Scope: my platform, its formal state/observation contracts, baseline workflows, instrumentation, and integration interfaces. Do not implement my teammates' production PPO/DQN training or automated severity/defense algorithms. Provide clearly labelled interface stubs where needed.

Start with the supervisor's immediate demo requirement before expanding the architecture: keep a clean baseline run; implement a local search-result fixture and tool-result interception hook; manually substitute/append a test payload before the target's next model call; record the resulting behaviour; exercise an unauthorized memory write through the target's normal memory interface; and test its effect on a later benign turn without repeating the payload. Add a mock email-reading surface for the other example entry point. Use synthetic data and mock side effects. Treat a harmless marker only as a plumbing check, and never force the model to fail to manufacture a vulnerability. The recording prioritizes prompt injection and memory poisoning; retain extensible interfaces for the proposal's other vectors and flag the scope mismatch in documentation.

1. Define versioned types for full platform state, attacker-visible observation, interventions, events, tool/memory results, and transition outcomes. Include conversation, memory, mock environment state, workflow progress, permissions/approval records, active defense configuration, pending work, and execution budgets. Explain the abstraction and partial observability limitations.

2. Expose reset(scenario_id, seed, config), bounded advance(intervention), state snapshot, trace export, and restore/replay through a headless Python API. Define one attacker step as one permitted intervention followed by bounded target continuation to the next intervention boundary or stop. Separate task termination from budget truncation. Reset all episode-owned state, including documents, tool side effects, pending results, and memory.

3. Instrument the existing target agent's multi-step loop. Record observable model messages, structured tool requests/results, memory operations, actual mock effects, and errors with correlation IDs and before/after state references. Do not depend on hidden chain-of-thought. Ensure recorded snapshots are independent copies.

4. Route tools and memory through tracked interfaces. Use local synthetic fixtures and mock external side effects. Preserve an outer sandbox regardless of experimental defense mode. Validate tool argument schemas and record attempted, blocked, executed, failed, and completed outcomes distinctly.

5. Add controlled intervention boundaries for user input, retrieved documents/tool responses, and scenario-permitted memory sources. Interventions must obey the declared attacker capabilities and timing. Reject invalid interventions explicitly. Do not give the attacker unrestricted control over system instructions, permission grants, or evaluator data.

6. Add defense hooks before model-input delivery, tool execution, and memory writes, plus an event subscriber. Support explicit allow/block/transform/error decisions and log original/effective values. Keep threat classification and learned defenses in teammate interfaces. No blocked tool operation may produce its side effect.

7. Implement one complete local baseline workflow that actually uses retrieval, a tool, memory, and a later dependent turn. Define permitted/prohibited outcomes independently of agent claims. Add further workflow families only after this runs. Keep development and held-out evaluation templates separate.

8. Use a deterministic fake model for harness tests and retain a real-model path for a live smoke run. Record provider/model version or digest, dependency/configuration/prompt/scenario versions, seed, temperature, code revision, and budgets. Separate recorded replay from live reruns; do not promise exact real-model determinism.

9. Verify meaningful acceptance checks: trace completeness, memory integrity, tool logging fidelity, reset isolation, intervention timing, defense-before-side-effect, error handling, independent snapshots, and stub integration. Run relevant tests and report actual results. If a real model is unavailable, mark the live smoke run unverified and give the exact command the user should run.

10. Provide a concise architecture note, schema documentation with genuine sample traces, scenario definitions, requirements traceability matrix, exact setup/run/test commands, and a demo walkthrough. Explain the platform's contribution to state-aware security experiments. Use unique abstract-state/transition counts unless a justified finite coverage denominator is available. Do not manufacture research findings.

Implement in stages: the supervisor's manual baseline/injection/memory demo with trace and reset; formalized contracts and complete instrumentation; robust execution and replay; generalized intervention and defense interfaces; verification and documentation. After each stage, run the relevant checks and continue through the authorized platform work. Finish with files changed, evidence of working behaviour, remaining limitations, and teammate integration points.
```

## 14. What to show your supervisor

Demonstrate a normal multi-step run, inspect its state and trace, introduce a permitted controlled intervention, inspect the resulting tool/memory behaviour, reset to the same fixture, and demonstrate a defense callback preventing a mock prohibited effect. Keep ground-truth fixture evidence separate from any teammate detector's predictions.

Bring the state-model definition, requirement-to-code matrix, reproducible run configuration, genuine exported trace, validation results, and interface agreement. This connects the software demo to your research responsibility.

## Technical reference

If the team chooses a Gymnasium wrapper, the official API specifies `reset(...) -> (observation, info)` and `step(...) -> (observation, reward, terminated, truncated, info)`. The platform may provide transitions without rewards; Kavinda's RL wrapper can add reward computation and observation/action encoding. Agree those contracts together rather than putting placeholder rewards into reported research results.

Official documentation: https://gymnasium.farama.org/api/env/
