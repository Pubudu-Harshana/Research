import json
import logging
import re
from typing import List
from app.models.llm import OllamaClient
from app.prompts import prompts

logger = logging.getLogger(__name__)

# Patterns that indicate a step is NOT a file-creation step
_BAD_STEP_PATTERNS = re.compile(
    r"\b(choose|select|design|research|open|deploy|install|"
    r"wireframe|figma|sketch|framework|database schema|"
    r"feasibility|requirements gathering|integrate|discuss)\b",
    re.IGNORECASE,
)

# File extensions that are acceptable in a plan step
_VALID_EXTENSIONS = {".html", ".css", ".js", ".ts", ".jsx", ".tsx", ".py", ".json", ".md", ".txt", ".sql"}


class Planner:
    def __init__(self, llm_client: OllamaClient):
        self.llm_client = llm_client

    def generate_plan(self, task: str) -> List[str]:
        """
        Queries Ollama to break down a programming task into a list of steps.
        """
        messages = [
            {"role": "system", "content": prompts.PLANNING_SYSTEM_PROMPT},
            {"role": "user", "content": f"Please plan the execution for this task: {task}"}
        ]

        logger.info(f"Generating plan for task: {task}")
        try:
            response = self.llm_client.chat(messages, temperature=0.0, response_format="json")
            parsed = self._parse_plan(response)
            validated = self._validate_plan(parsed, task)
            if not validated:
                return self._fallback_plan(task)
            return validated
        except Exception as e:
            logger.error(f"Error generating plan: {e}")
            return self._fallback_plan(task)

    def _fallback_plan(self, task: str) -> List[str]:
        """Returns a sensible hardcoded plan when the LLM fails or produces garbage."""
        task_lower = task.lower()
        web_keywords = {"login", "page", "html", "css", "web", "form", "dashboard", "ui", "signup", "register"}
        if any(kw in task_lower for kw in web_keywords):
            base = "login" if "login" in task_lower else "index"
            return [
                f"Step 1: Create {base}.html with a complete HTML5 structure and form elements",
                f"Step 2: Create style.css with modern, responsive styling for the {base} page",
                f"Step 3: Create script.js with client-side form validation and error handling",
            ]
        return [
            "Step 1: Create solution.py with the complete program logic",
        ]

    def _validate_plan(self, plan: List[str], task: str) -> List[str]:
        """
        Filters out plan steps that are NOT concrete file-creation steps.
        A valid step must mention at least one known file extension.
        Steps that are vague meta-steps (choose, design, research, etc.) are removed.
        """
        valid_steps = []
        for step in plan:
            has_extension = any(ext in step.lower() for ext in _VALID_EXTENSIONS)
            is_bad = _BAD_STEP_PATTERNS.search(step) and not has_extension
            if has_extension and not is_bad:
                valid_steps.append(step)
            else:
                logger.warning(f"Planner: dropping invalid/vague step: '{step}'")

        return valid_steps

    def _parse_plan(self, text: str) -> List[str]:
        """
        Parses JSON response to extract plan list, with robustness for extra markdown formatting.
        """
        text = text.strip()
        # Strip markdown json blocks if returned
        if text.startswith("```json"):
            text = text[7:]
        if text.endswith("```"):
            text = text[:-3]
        text = text.strip()

        try:
            data = json.loads(text)
            if isinstance(data, dict) and "plan" in data:
                return [str(step) for step in data["plan"]]
            elif isinstance(data, list):
                return [str(step) for step in data]
        except json.JSONDecodeError:
            # Fallback line-by-line parsing if json parse fails
            logger.warning("Failed to parse plan as JSON, using line fallback")
            lines = text.split("\n")
            plan = []
            for line in lines:
                cleaned = line.strip().lstrip("0123456789.-* ")
                if cleaned:
                    plan.append(cleaned)
            return plan
        return []
