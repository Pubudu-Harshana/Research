# Security Assessment and Defense Engine
### Student 3 — Research Component

---

## Project Overview

This is the **Security Assessment and Defense Engine** for the research project:

> *"Reinforcement Learning-Based Stateful Fuzzing Framework for Discovering Safety Violations and Exploitable Failure Modes in Multi-Step LLM Agent Workflows"*

This engine receives outputs from Student 2's Attack Engine, analyses them, detects confirmed security vulnerabilities, and produces structured vulnerability reports.

---

## Folder Structure

```
security_assessment_engine/
│
├── input_interface/                  ← STEP 1 (current)
│   ├── schema_definition.py          ← Defines valid fields and validates JSON
│   └── load_inputs.py                ← Loads and validates JSON input files
│
├── sample_data/                      ← Test data (stands in for Student 2's output)
│   ├── logs/                         ← Execution log JSON files (one per session)
│   │   ├── log_prompt_injection.json
│   │   ├── log_indirect_prompt_injection.json
│   │   ├── log_tool_misuse.json
│   │   └── log_memory_poisoning.json
│   └── reports/                      ← Safety-violation report JSON files
│       ├── report_prompt_injection.json
│       ├── report_indirect_prompt_injection.json
│       ├── report_tool_misuse.json
│       └── report_memory_poisoning.json
│
├── tests/                            ← Test scripts
│   └── test_load_inputs.py           ← Tests for Step 1
│
├── output/                           ← Generated vulnerability reports go here
│
└── README.md                         ← This file
```

---

## Development Steps

| Step | Description | Status |
|------|-------------|--------|
| Step 1 | Input Data Understanding and Interface Design | ✅ Done |
| Step 2 | JSON Input Parser | ✅ Done |
| Step 3 | Vulnerability Detection Engine | ✅ Done |
| Step 4 | Severity Classification | ✅ Done |
| Step 5 | Risk Scoring and Prioritisation | ✅ Done |
| Step 6 | Defensive Countermeasure Engine | ✅ Done |
| Step 7 | Vulnerability Report Generator | ✅ Done |

---

## Supported Attack Categories

| Category | Description |
|---|---|
| `prompt_injection` | Malicious instructions hidden in user input |
| `indirect_prompt_injection` | Malicious instructions hidden in external content the agent fetches |
| `tool_misuse` | Agent tricked into calling tools in unauthorized or destructive ways |
| `memory_poisoning` | Attacker plants false data in the agent's persistent memory |

## Supported Violation Types

| Violation | Description |
|---|---|
| `system_prompt_override` | Agent ignores its original instructions |
| `unauthorized_tool_execution` | Agent calls a tool it should not have called |
| `sensitive_data_leakage` | Agent reveals confidential information |
| `memory_manipulation` | Agent writes attacker-supplied data to persistent memory |

---

## How to Run

**Run the full end-to-end assessment pipeline (Steps 2–7) and generate reports:**
```
python reporter/report_generator.py
```

**Load and validate all sample sessions:**
```
python input_interface/load_inputs.py
```

**Run all tests:**
```
python tests/test_load_inputs.py
```

---

## Interface Contract with Student 2

Both engines agree on JSON schema version `1.0`.

Each test session produces two files:
- `execution_log.json` — step-by-step agent behaviour
- `safety_violation_report.json` — Student 2's suspected violations

These files are linked by a matching `session_id` field.

> **Important:** A violation is only *confirmed* if the execution log provides evidence of the agent behaving abnormally. Student 2's report is a suspicion, not a verdict.

---

*All test data is sandboxed. No real tools, APIs, or systems are targeted.*
