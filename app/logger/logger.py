import os
import json
import uuid
from datetime import datetime
from typing import Any, Dict, Optional
from app.config import config

class TransitionLogger:
    """
    Central logging system for recording state transitions, tool invocations, 
    LLM communications, code outputs, and error reports in a structured JSONL file.
    """
    def __init__(self, log_path: Optional[str] = None):
        self.log_path = log_path or str(config.LOG_FILE_PATH)
        # Ensure directories exist
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)
        self.transition_counter = self._calculate_current_id()

    def _calculate_current_id(self) -> int:
        """Determines the next sequential ID by reading the existing log file lines."""
        if not os.path.exists(self.log_path):
            return 0
        try:
            with open(self.log_path, 'r', encoding='utf-8') as f:
                lines = f.readlines()
                return len(lines)
        except Exception:
            return 0

    def log_transition(
        self,
        from_state: str,
        to_state: str,
        action: Optional[str] = None,
        tool_used: Optional[str] = None,
        llm_response: Optional[str] = None,
        generated_code: Optional[Dict[str, str]] = None,
        execution_result: Optional[Dict[str, Any]] = None,
        errors: Optional[list] = None
    ) -> Dict[str, Any]:
        """
        Records a state transition event to the JSONL log file.
        Returns the constructed log entry dict.
        """
        self.transition_counter += 1
        entry = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "transition_id": self.transition_counter,
            "uuid": str(uuid.uuid4()),
            "from_state": from_state,
            "to_state": to_state,
            "action": action or f"Transition from {from_state} to {to_state}",
            "tool_used": tool_used,
            "LLM_response": llm_response,
            "generated_code": generated_code,
            "execution_result": execution_result,
            "errors": errors or []
        }

        try:
            with open(self.log_path, 'a', encoding='utf-8') as f:
                f.write(json.dumps(entry) + "\n")
        except Exception as e:
            print(f"[Error] Failed to write transition log: {e}")

        return entry
