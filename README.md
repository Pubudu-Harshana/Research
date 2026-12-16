# Stateful AI Coding Agent (SUT for RL Stateful Fuzzing Framework)

This repository contains a **Stateful AI Coding Agent** designed as the **System Under Test (SUT)** for future Reinforcement Learning-based Stateful Fuzzing research. It operates entirely locally using Ollama (`llama3.2`) and does not rely on external cloud dependencies or API keys.

The architecture emphasizes modularity, separation of concerns, explicit state management, and clear coverage and reward hooks to enable RL agents to discover security violations, unexpected state transitions, and failure modes.

---

## 🛠️ Architecture Overview

The system is organized into clean, single-responsibility modules under the `app/` folder:

```
Coding_Agent/
├── app/
│   ├── config/          # Central configuration settings
│   ├── agent/           # StateMachine & Agent execution coordinator
│   ├── states/          # Enums and Pydantic schema for AgentState
│   ├── planner/         # Task decomposer and planning logic
│   ├── models/          # Local Ollama LLM wrapper client
│   ├── tools/           # File operations & Code execution sandbox tools
│   ├── memory/          # Short/Long-term JSON-serialized memories
│   ├── observation/     # Feature extractor/observation vector for RL
│   ├── coverage/        # Visited state/transition coverage tracker
│   ├── reward/          # Feedback reward calculator
│   ├── logger/          # Structured JSONL transition logger
│   ├── prompts/         # Base system instruction templates
│   └── fuzzer/          # Documentation regarding RL fuzzer hooks
├── workspace/           # Directory restricted workspace for generated files
├── logs/                # Outputs of transitions and debug files
├── tests/               # Pytest unit tests suite
├── main.py              # CLI Terminal Chat UI
└── requirements.txt     # Python requirements list
```

### 🔁 Explicit State Machine
The execution runs through an explicit state machine defining 12 states:
- `IDLE`, `RECEIVE_REQUEST`, `PLANNING`, `TOOL_SELECTION`, `CODE_GENERATION`, `FILE_WRITING`, `CODE_EXECUTION`, `VALIDATION`, `ERROR_ANALYSIS`, `REPAIR`, `FINISHED`, `FAILED`.

Transitions are verified using pre-configured transition rules, but invalid/unexpected transitions are logged and supported (with negative reward penalties) to accommodate fuzzer explorations.

---

## 🚀 Setup & Execution

### 1. Prerequisites
- **Python 3.11+**
- **Ollama** installed and running.
- Pull the required model locally:
  ```bash
  ollama pull llama3.2
  ```

### 2. Install Dependencies
Create a virtual environment and install dependencies:
```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

### 3. Start Terminal Chat
Launch the agent CLI interface:
```bash
python main.py
```

Example interaction:
```
You: Write a Python program that checks if a word is a palindrome.
Agent:
Receiving request...
Planning...
Selecting appropriate tool...
Generating code...
Writing files...
Executing code...
Validating output...
Completed successfully!
```

---

## 🧪 Testing

The codebase is covered by an automated test suite verifying tool safety constraints, state transitions, observations, coverage tracking, and rewards.

Run all tests via pytest:
```bash
.venv\Scripts\python -m pytest
```

---

## 📈 Research Hooks (RL & Fuzzing)

Refer to the fuzzer integration documentation in [app/fuzzer/README.md](file:///f:/Coding_Agent/app/fuzzer/README.md) to learn how to:
- Inject invalid/unexpected state transitions.
- Corrupt/mutate short-term and preference memory structures.
- Extract flat observation vectors for neural net policy learning.
- Configure coverage metric tracking.

---

## 🔗 Integrated Platform & Security Assessment Engine

See [docs/INTEGRATION.md](docs/INTEGRATION.md) for the runtime integration between `app/platform/` and `security_assessment_engine/`:

- **Run all tests (platform + assessment engine + integration):**
  ```powershell
  .\.venv\Scripts\python.exe -m pytest -v
  ```
- **Run the 5-scenario integrated demo (deterministic fake target):**
  ```powershell
  .\.venv\Scripts\python.exe scripts\run_integrated_demo.py
  ```
- **Run the 5-scenario integrated demo against live local Ollama (`llama3.2`):**
  ```powershell
  .\.venv\Scripts\python.exe scripts\run_integrated_demo.py --live
  ```

Each execution prints its report paths and creates a unique directory under
`logs/integrated_demo/fake/run-<id>/` or `logs/integrated_demo/live/run-<id>/`.
Incomplete/error runs retain their evidence and exit with a nonzero status.
Empty/invalid model responses and missing required workflow steps also fail
validation. Start local real-model verification with
`python scripts/run_integrated_demo.py --live --baseline-only` and inspect
`workflow_checks_passed`, `issues`, and `model_output_errors` in the summary.
