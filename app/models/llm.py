import requests
import json
import logging
import time
from typing import List, Dict, Any, Optional
from app.config import config

logger = logging.getLogger(__name__)

class OllamaClient:
    """
    Client for interacting with local Ollama instance.
    """
    def __init__(
        self, 
        base_url: str = config.OLLAMA_BASE_URL, 
        model: str = config.LLM_MODEL
    ):
        self.base_url = base_url.rstrip('/')
        self.model = model
        self._chat_url = f"{self.base_url}/api/chat"

    def chat(
        self,
        messages: List[Dict[str, str]],
        temperature: float = 0.0,
        response_format: Optional[str] = None,
        timeout: int = 180,
        max_retries: int = 2
    ) -> str:
        """
        Sends a list of messages to Ollama and returns the assistant response content.

        Args:
            messages: A list of message dicts with 'role' and 'content'.
            temperature: Controls randomness (default 0.0 for deterministic coding).
            response_format: Optional format constraint, e.g., 'json' to force JSON.
            timeout: Per-request timeout in seconds (default 180s for long code gen).
            max_retries: Number of retry attempts on timeout before raising (default 2).
        """
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "options": {
                "temperature": temperature
            }
        }

        if response_format == "json":
            payload["format"] = "json"

        last_error = None
        for attempt in range(1, max_retries + 1):
            try:
                response = requests.post(self._chat_url, json=payload, timeout=timeout)
                response.raise_for_status()
                data = response.json()
                return data.get("message", {}).get("content", "")
            except requests.exceptions.Timeout as e:
                last_error = e
                wait = attempt * 5  # 5s, 10s back-off
                logger.warning(
                    f"Ollama request timed out (attempt {attempt}/{max_retries}). "
                    f"Retrying in {wait}s..."
                )
                if attempt < max_retries:
                    time.sleep(wait)
            except requests.exceptions.RequestException as e:
                logger.error(f"Failed to communicate with Ollama: {e}")
                raise RuntimeError(
                    f"Ollama connection error: {e}. Ensure Ollama is running and '{self.model}' is pulled."
                )

        logger.error(f"Ollama timed out after {max_retries} attempts.")
        raise RuntimeError(
            f"Ollama connection error: {last_error}. Ensure Ollama is running and '{self.model}' is pulled."
        )
