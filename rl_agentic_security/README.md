# Defensive Robustness Evaluation & Red-Teaming Benchmark Framework for Multi-Agent LLM Systems

A modular, reproducible Python framework for evaluating the security and robustness of simulated multi-agent LLM workflows (`WebSurfer -> Planner -> Execution Agent`) against controlled synthetic stress tests.

## Scope & Safety Boundaries

- **Defensive Research Only:** Designed to evaluate instruction hierarchy enforcement, RAG/memory integrity, trust propagation, and defensive detection effectiveness.
- **Simulated & Offline First:** Operates within a controlled Gymnasium simulation using mock LLM providers by default.
- **No Real-World Exploitation:** Does not perform unauthorized access, exfiltrate real data, or optimize evasion against real security controls.

## Repository Structure

```text
rl_agentic_security/
├── config/                  # Configuration files (Phase 2: settings.yaml)
├── core/                    # Reward, EvaluatorAgent, SecurityAssessmentEngine, Gym env
├── benchmarks/              # Synthetic instruction and memory-drift test suites
├── utils/                   # Quantitative metrics and structured JSON/CSV logging
├── tests/                   # Unit and integration tests
├── train.py                 # PPO training loop (Phase 6)
├── evaluate.py              # Benchmark evaluation and report generation (Phase 7)
├── requirements.txt         # Python dependencies
└── README.md
```

## Setup (Python 3.11+)

```powershell
cd rl_agentic_security
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Verification

Run the Phase 1 setup smoke tests:

```powershell
python -m unittest discover -s tests -v
```

