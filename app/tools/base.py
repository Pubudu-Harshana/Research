from abc import ABC, abstractmethod
from typing import Any, Dict

class BaseTool(ABC):
    """
    Abstract base class for all tools available to the Agent.
    """
    @property
    @abstractmethod
    def name(self) -> str:
        """Name of the tool."""
        pass

    @property
    @abstractmethod
    def description(self) -> str:
        """Description of what the tool does and its parameters."""
        pass

    @abstractmethod
    def execute(self, **kwargs) -> Any:
        """Executes the tool with the given keyword arguments."""
        pass

    def to_dict(self) -> Dict[str, str]:
        """Returns tool schema representation for logs or prompts."""
        return {
            "name": self.name,
            "description": self.description
        }
