import os
from pathlib import Path

# Base directories
BASE_DIR = Path(__file__).resolve().parent.parent.parent
WORKSPACE_DIR = BASE_DIR / "workspace"
GENERATED_CODE_DIR = WORKSPACE_DIR / "generated_code"
LOGS_DIR = BASE_DIR / "logs"
LOG_FILE_PATH = LOGS_DIR / "agent_transitions.jsonl"

# LLM Configurations
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
LLM_MODEL = os.getenv("LLM_MODEL", "llama3.2")

# Agent Execution Limits
MAX_REPAIR_ATTEMPTS = int(os.getenv("MAX_REPAIR_ATTEMPTS", "3"))
EXECUTION_TIMEOUT = float(os.getenv("EXECUTION_TIMEOUT", "10.0"))  # in seconds

# Ensure base directories exist
os.makedirs(WORKSPACE_DIR, exist_ok=True)
os.makedirs(GENERATED_CODE_DIR, exist_ok=True)
os.makedirs(LOGS_DIR, exist_ok=True)
