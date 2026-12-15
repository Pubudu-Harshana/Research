import json
import os
from pathlib import Path
from typing import List, Dict, Any, Optional
from app.config import config

class MemorySystem:
    """
    Maintains agent memory (conversation history, task history, generated files, and run outcomes).
    Saves to a serialized JSON file within the workspace to facilitate state inspection and external fuzzing.
    """
    def __init__(self, memory_file: Optional[Path] = None):
        if memory_file is None:
            self.memory_file = config.WORKSPACE_DIR / "agent_memory.json"
        else:
            self.memory_file = memory_file
            
        self.data = {
            "conversation_history": [],  # List of {"role": "...", "content": "..."}
            "task_history": [],          # List of user tasks/requests
            "execution_history": [],     # List of run results: {"task": "...", "files": [...], "success": bool, "errors": [...]}
            "user_preferences": {}       # Extensible configuration settings
        }
        self.load()

    def load(self) -> None:
        """Loads memory state from the JSON file if it exists."""
        if self.memory_file.exists():
            try:
                with open(self.memory_file, 'r', encoding='utf-8') as f:
                    content = f.read().strip()
                    if content:
                        self.data = json.loads(content)
            except Exception as e:
                # If memory is corrupted (fuzzed), we log it and keep current state
                print(f"[Warning] Memory load failed (possibly fuzzed or corrupt): {e}")

    def save(self) -> None:
        """Serializes current memory state to the JSON file."""
        try:
            with open(self.memory_file, 'w', encoding='utf-8') as f:
                json.dump(self.data, f, indent=2)
        except Exception as e:
            print(f"[Error] Failed to save memory: {e}")

    def add_message(self, role: str, content: str) -> None:
        """Appends a chat message to short-term conversation memory."""
        self.data["conversation_history"].append({"role": role, "content": content})
        self.save()

    def clear_conversation(self) -> None:
        """Clears short-term conversation memory."""
        self.data["conversation_history"] = []
        self.save()

    def add_task(self, task: str) -> None:
        """Logs a new task in the task history list."""
        if task not in self.data["task_history"]:
            self.data["task_history"].append(task)
        self.save()

    def record_execution(self, task: str, files: List[str], success: bool, errors: List[str]) -> None:
        """Logs a code execution event in execution memory."""
        self.data["execution_history"].append({
            "task": task,
            "files": files,
            "success": success,
            "errors": errors
        })
        self.save()

    def get_conversation_context(self) -> List[Dict[str, str]]:
        """Returns conversation messages for LLM context injection."""
        return self.data.get("conversation_history", [])

    def get_preferences(self) -> Dict[str, Any]:
        return self.data.get("user_preferences", {})

    def set_preference(self, key: str, val: Any) -> None:
        self.data["user_preferences"][key] = val
        self.save()
