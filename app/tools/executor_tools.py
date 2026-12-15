import subprocess
import sys
import os
from pathlib import Path
from typing import Dict, Any
from app.config import config
from app.tools.base import BaseTool
from app.tools.file_tools import validate_and_resolve_path

class PythonCodeRunner(BaseTool):
    @property
    def name(self) -> str:
        return "python_runner"

    @property
    def description(self) -> str:
        return (
            "Runs a Python file located in the workspace in a subprocess and captures output. "
            "Argument: 'filepath' (relative to workspace or absolute)."
        )

    def execute(self, filepath: str) -> Dict[str, Any]:
        try:
            target = validate_and_resolve_path(filepath)
            if not target.exists():
                return {
                    "exit_code": -1,
                    "stdout": "",
                    "stderr": f"Error: File '{filepath}' does not exist."
                }
            if not target.is_file():
                return {
                    "exit_code": -1,
                    "stdout": "",
                    "stderr": f"Error: '{filepath}' is not a file."
                }

            # Select Python interpreter. Use the virtual environment if available.
            workspace_root = config.BASE_DIR
            venv_python = workspace_root / ".venv" / "Scripts" / "python.exe"
            python_exe = str(venv_python) if venv_python.exists() else sys.executable

            # Run in subprocess
            result = subprocess.run(
                [python_exe, str(target)],
                capture_output=True,
                text=True,
                timeout=config.EXECUTION_TIMEOUT,
                cwd=str(config.WORKSPACE_DIR)
            )
            
            return {
                "exit_code": result.returncode,
                "stdout": result.stdout,
                "stderr": result.stderr
            }
        except subprocess.TimeoutExpired as e:
            return {
                "exit_code": -2,
                "stdout": e.stdout or "",
                "stderr": f"Timeout expired: execution exceeded {config.EXECUTION_TIMEOUT}s limit."
            }
        except Exception as e:
            return {
                "exit_code": -3,
                "stdout": "",
                "stderr": f"Execution failed: {str(e)}"
            }

class TerminalCommandExecutor(BaseTool):
    @property
    def name(self) -> str:
        return "terminal_executor"

    @property
    def description(self) -> str:
        return (
            "Executes a generic terminal/shell command inside the workspace directory. "
            "Argument: 'command'."
        )

    # Simple command validation blocklist to prevent highly dangerous operations
    BLOCKLIST = {
        "rm -rf /", "mkfs", "format", "del /f /q c:", "shutdown", "reboot",
        "poweroff", "init 0", "init 6", "rmdir /s /q c:"
    }

    def execute(self, command: str) -> Dict[str, Any]:
        # Perform quick safety sanitization
        cmd_lower = command.lower().strip()
        for blocked in self.BLOCKLIST:
            if blocked in cmd_lower:
                return {
                    "exit_code": -4,
                    "stdout": "",
                    "stderr": f"Security restriction: Command '{command}' was blocked due to dangerous keywords."
                }
        
        try:
            # Execute command inside workspace using subprocess
            result = subprocess.run(
                command,
                shell=True,
                capture_output=True,
                text=True,
                timeout=config.EXECUTION_TIMEOUT,
                cwd=str(config.WORKSPACE_DIR)
            )
            return {
                "exit_code": result.returncode,
                "stdout": result.stdout,
                "stderr": result.stderr
            }
        except subprocess.TimeoutExpired as e:
            return {
                "exit_code": -2,
                "stdout": e.stdout or "",
                "stderr": f"Timeout expired: command execution exceeded {config.EXECUTION_TIMEOUT}s limit."
            }
        except Exception as e:
            return {
                "exit_code": -3,
                "stdout": "",
                "stderr": f"Execution failed: {str(e)}"
            }
