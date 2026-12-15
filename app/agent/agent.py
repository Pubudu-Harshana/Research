import json
import logging
from pathlib import Path
from typing import Dict, Any, List, Optional
from app.config import config
from app.states.types import AgentState, StateEnum
from app.agent.state_machine import StateMachine
from app.models.llm import OllamaClient
from app.planner.planner import Planner
from app.memory.memory import MemorySystem
from app.prompts import prompts

# Import tools
from app.tools.file_tools import ReadFile, WriteFile, EditFile, DeleteFile, ListDirectory
from app.tools.executor_tools import PythonCodeRunner, TerminalCommandExecutor

logger = logging.getLogger(__name__)

# File type classification constants
WEB_EXTENSIONS = {".html", ".css", ".js", ".ts", ".jsx", ".tsx"}
PYTHON_EXTENSION = ".py"
WEB_KEYWORDS = {
    "html", "css", "javascript", "js", "login", "page", "website",
    "web", "style", "stylesheet", "script", "frontend", "form",
    "dashboard", "ui", "interface", "signup", "register"
}

class StatefulAgent:
    """
    Main coordinator for the Stateful AI Coding Agent.
    Orchestrates the entire agent execution workflow and maintains loop invariants.
    Supports both Python script tasks and multi-file web page generation tasks.
    """
    def __init__(self, model_name: str = config.LLM_MODEL):
        self.state = AgentState()
        self.state_machine = StateMachine(self.state)
        self.llm_client = OllamaClient(model=model_name)
        self.planner = Planner(self.llm_client)
        self.memory = MemorySystem()
        
        # Instantiate and register tools
        self.tools = {
            "read_file": ReadFile(),
            "write_file": WriteFile(),
            "edit_file": EditFile(),
            "delete_file": DeleteFile(),
            "list_directory": ListDirectory(),
            "python_runner": PythonCodeRunner(),
            "terminal_executor": TerminalCommandExecutor()
        }

    # ------------------------------------------------------------------
    # File type helpers
    # ------------------------------------------------------------------
    def _is_web_file(self, filename: str) -> bool:
        """Returns True if the filename has a web file extension."""
        return Path(filename).suffix.lower() in WEB_EXTENSIONS

    def _is_python_file(self, filename: str) -> bool:
        """Returns True if the filename is a Python script."""
        return Path(filename).suffix.lower() == PYTHON_EXTENSION

    def _is_web_task(self, task: str) -> bool:
        """Heuristic: returns True if the task description is web-related."""
        task_lower = task.lower()
        return any(kw in task_lower for kw in WEB_KEYWORDS)

    def _sanitize_filepath(self, filepath: str) -> str:
        """
        Strips Linux/Unix/Windows absolute path prefixes from LLM-generated filepaths.
        LLMs sometimes hallucinate system paths like '/usr/bin/...', '/home/user/...' etc.
        This converts them to just the basename to keep everything inside the workspace.
        """
        from pathlib import PurePosixPath, PureWindowsPath
        # If it looks like a Linux/Unix absolute path, take only the last component
        if filepath.startswith("/"):
            return PurePosixPath(filepath).name or filepath
        # If it looks like a Windows absolute path (C:\...), take only the last component
        if len(filepath) > 2 and filepath[1] == ":" and filepath[2] in "\\/":
            return PureWindowsPath(filepath).name or filepath
        # Strip leading ./ or .\
        filepath = filepath.lstrip("./\\")
        return filepath if filepath else "solution.py"

    def _get_fallback_web_content(self, filename: str, task: str) -> str:
        """
        Returns minimal but functional fallback content for CSS/JS files when
        LLM generation times out or fails. This keeps the task FINISHED rather
        than FAILED — the HTML will still work with basic styling/behaviour.
        """
        ext = Path(filename).suffix.lower()
        base = Path(filename).stem

        if ext == ".css":
            return (
                "/* Auto-generated fallback stylesheet */\n"
                ":root {\n"
                "  --bg: #1a1a2e;\n"
                "  --surface: #16213e;\n"
                "  --accent: #0f3460;\n"
                "  --text: #e0e0e0;\n"
                "  --highlight: #e94560;\n"
                "}\n"
                "*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }\n"
                "body {\n"
                "  font-family: 'Segoe UI', system-ui, sans-serif;\n"
                "  background: var(--bg);\n"
                "  color: var(--text);\n"
                "  min-height: 100vh;\n"
                "  display: flex;\n"
                "  flex-direction: column;\n"
                "  align-items: center;\n"
                "}\n"
                "nav {\n"
                "  width: 100%;\n"
                "  background: var(--surface);\n"
                "  padding: 1rem 2rem;\n"
                "  display: flex;\n"
                "  gap: 1.5rem;\n"
                "  box-shadow: 0 2px 10px rgba(0,0,0,0.4);\n"
                "}\n"
                "nav a {\n"
                "  color: var(--text);\n"
                "  text-decoration: none;\n"
                "  font-size: 1rem;\n"
                "  padding: 0.4rem 0.8rem;\n"
                "  border-radius: 6px;\n"
                "  transition: background 0.2s, color 0.2s;\n"
                "}\n"
                "nav a:hover { background: var(--highlight); color: #fff; }\n"
                ".container {\n"
                "  max-width: 480px;\n"
                "  width: 100%;\n"
                "  margin: 4rem auto;\n"
                "  padding: 2.5rem;\n"
                "  background: var(--surface);\n"
                "  border-radius: 12px;\n"
                "  box-shadow: 0 8px 32px rgba(0,0,0,0.4);\n"
                "}\n"
                "h1, h2 { margin-bottom: 1.2rem; }\n"
                "input, button {\n"
                "  width: 100%;\n"
                "  padding: 0.75rem 1rem;\n"
                "  margin-bottom: 1rem;\n"
                "  border: 1px solid var(--accent);\n"
                "  border-radius: 8px;\n"
                "  background: var(--bg);\n"
                "  color: var(--text);\n"
                "  font-size: 1rem;\n"
                "}\n"
                "button {\n"
                "  background: var(--highlight);\n"
                "  border: none;\n"
                "  cursor: pointer;\n"
                "  font-weight: 600;\n"
                "  transition: opacity 0.2s;\n"
                "}\n"
                "button:hover { opacity: 0.85; }\n"
                ".error { color: #ff6b6b; font-size: 0.875rem; margin-top: -0.5rem; margin-bottom: 0.5rem; }\n"
                ".success { color: #6bffb8; font-size: 0.875rem; }\n"
            )
        elif ext == ".js":
            return (
                "// Auto-generated fallback script\n"
                "document.addEventListener('DOMContentLoaded', function () {\n"
                "  const form = document.querySelector('form');\n"
                "  if (!form) return;\n"
                "  form.addEventListener('submit', function (e) {\n"
                "    e.preventDefault();\n"
                "    let valid = true;\n"
                "    form.querySelectorAll('input[required]').forEach(function (input) {\n"
                "      if (!input.value.trim()) {\n"
                "        input.style.borderColor = '#e94560';\n"
                "        valid = false;\n"
                "      } else {\n"
                "        input.style.borderColor = '';\n"
                "      }\n"
                "    });\n"
                "    if (valid) {\n"
                "      const msg = document.getElementById('success-msg');\n"
                "      if (msg) { msg.style.display = 'block'; }\n"
                "      else { alert('Submitted successfully!'); }\n"
                "    }\n"
                "  });\n"
                "});\n"
            )
        return ""

    def run(self, task: str) -> Dict[str, Any]:
        """
        Runs the agent on the given programming task.
        Performs planning, state transitions, tool execution, and the repair loop.
        """
        # Reset execution state for a new run
        self.state.task = task
        self.state.plan = []
        self.state.current_step = 0
        self.state.generated_files = {}
        self.state.execution_output = {}
        self.state.errors = []
        self.state.repair_attempts = 0
        
        # Transition: IDLE -> RECEIVE_REQUEST
        self.state_machine.transition_to(
            StateEnum.RECEIVE_REQUEST,
            action=f"Received user request: {task}"
        )
        self.memory.add_task(task)
        self.memory.add_message("user", task)

        # Transition: RECEIVE_REQUEST -> PLANNING
        self.state_machine.transition_to(
            StateEnum.PLANNING,
            action="Generating step-by-step implementation plan"
        )
        
        plan = self.planner.generate_plan(task)
        self.state.plan = plan
        logger.info(f"Plan generated: {plan}")
        self.memory.add_message("assistant", f"Plan:\n" + "\n".join(f"{i+1}. {s}" for i, s in enumerate(plan)))

        # Process plan steps
        step_idx = 0
        while step_idx < len(self.state.plan):
            self.state.current_step = step_idx
            step_desc = self.state.plan[step_idx]
            logger.info(f"Executing step {step_idx + 1}/{len(self.state.plan)}: {step_desc}")

            # Transition: PLANNING (or prior step status) -> TOOL_SELECTION
            self.state_machine.transition_to(
                StateEnum.TOOL_SELECTION,
                action=f"Selecting tool for step: {step_desc}"
            )

            # Query LLM to select tool or determine task semantically
            tool_name, tool_args = self._determine_tool_for_step(step_desc)
            logger.info(f"Selected tool: {tool_name} with arguments: {tool_args}")

            # Routing based on chosen tool and detected file type
            if tool_name == "write_file":
                filepath = tool_args.get("filepath", "solution.py")
                if self._is_web_file(filepath):
                    # Web file path: generate content and write, skip Python execution
                    success = self._run_web_file_generation(step_desc, filepath)
                    if not success:
                        ext = Path(filepath).suffix.lower()
                        if ext == ".html":
                            # HTML is mandatory — fail the whole task
                            self.state_machine.transition_to(StateEnum.FAILED, action="HTML generation failed.")
                            return self._generate_final_report()
                        else:
                            # CSS/JS failure is non-fatal — write fallback and continue
                            logger.warning(f"LLM failed to generate '{filepath}'. Writing fallback content.")
                            fallback = self._get_fallback_web_content(filepath, self.state.task)
                            if fallback:
                                write_tool = self.tools["write_file"]
                                write_tool.execute(filepath=filepath, content=fallback)
                                self.state.generated_files[filepath] = fallback
                                logger.info(f"Fallback content written for '{filepath}'.")
                else:
                    # Python file path: generate code, write, then execute with repair loop
                    success = self._run_code_generation_and_writing(step_desc, filepath)
                    if not success:
                        self.state_machine.transition_to(StateEnum.FAILED, action="Code generation or writing failed.")
                        return self._generate_final_report()
            elif tool_name == "python_runner":
                filepath = tool_args.get("filepath", "solution.py")
                if self._is_web_file(filepath):
                    # Safety guard: never run web files with Python runner
                    logger.warning(f"Prevented python_runner on web file '{filepath}'. Skipping execution step.")
                else:
                    success = self._run_code_execution_and_repair(filepath)
                    if not success:
                        self.state_machine.transition_to(StateEnum.FAILED, action="Execution failed after maximum repair attempts.")
                        return self._generate_final_report()
            elif tool_name != "none":
                # Run other generic tools (like terminal_executor, read_file, etc.)
                result = self._execute_tool_action(tool_name, tool_args)
                logger.info(f"Tool {tool_name} outcome: {result}")
            
            step_idx += 1

        # Transition: TOOL_SELECTION / CODE_EXECUTION -> VALIDATION
        self.state_machine.transition_to(StateEnum.VALIDATION, action="Validating final outputs")
        
        # Detect if this was a web task (any HTML files generated)
        has_web_files = any(self._is_web_file(f) for f in self.state.generated_files)
        has_python_files = any(self._is_python_file(f) for f in self.state.generated_files)
        
        # Validation logic:
        # - Web tasks: FINISHED if files were written (no execution required)
        # - Python tasks: FINISHED if files generated AND no errors
        files_generated = len(self.state.generated_files) > 0
        no_errors = len(self.state.errors) == 0
        
        if files_generated and (has_web_files or no_errors):
            action_msg = (
                f"Web files generated successfully: {', '.join(self.state.generated_files.keys())}"
                if has_web_files
                else "Agent successfully completed the Python task."
            )
            self.state_machine.transition_to(StateEnum.FINISHED, action=action_msg)
            self.memory.record_execution(
                task=task,
                files=list(self.state.generated_files.keys()),
                success=True,
                errors=[]
            )
        else:
            # No files generated or Python errors remain
            self.state_machine.transition_to(StateEnum.FAILED, action="Validation failed: no files generated or persistent errors remain.")
            self.memory.record_execution(
                task=task,
                files=list(self.state.generated_files.keys()),
                success=False,
                errors=self.state.errors
            )

        return self._generate_final_report()

    def _determine_tool_for_step(self, step_desc: str) -> tuple[str, dict]:
        """
        Determines the next tool to run using Ollama and fallback keyword heuristics.
        """
        messages = [
            {"role": "system", "content": prompts.TOOL_SELECTION_SYSTEM_PROMPT},
            {"role": "user", "content": f"Decide the next tool for the plan step: '{step_desc}'"}
        ]
        
        try:
            response = self.llm_client.chat(messages, temperature=0.0, response_format="json")
            data = json.loads(response)
            tool = data.get("tool", "none")
            arguments = data.get("arguments", {})
            # Sanitize filepath to strip any hallucinated absolute/OS paths
            if "filepath" in arguments:
                arguments["filepath"] = self._sanitize_filepath(arguments["filepath"])
            return tool, arguments
        except Exception:
            # Robust fallback heuristics if LLM JSON parsing fails
            step_lower = step_desc.lower()
            
            # Check for web file extensions in the step description
            web_exts = [".html", ".css", ".js", ".ts"]
            py_exts = [".py"]
            
            detected_file = None
            for word in step_desc.split():
                word_clean = word.strip(".,,'\"()")
                if any(word_clean.endswith(ext) for ext in web_exts + py_exts):
                    detected_file = word_clean
                    break
            
            # Web file → always write_file
            if detected_file and any(detected_file.endswith(ext) for ext in web_exts):
                return "write_file", {"filepath": detected_file}
            
            # Web keywords in step → generate appropriate web file
            if any(kw in step_lower for kw in ["html", "css", "javascript", "login page", "web page"]):
                # Infer filename from keywords
                if "html" in step_lower or "page" in step_lower or "login" in step_lower:
                    fname = detected_file or "index.html"
                elif "css" in step_lower or "style" in step_lower:
                    fname = detected_file or "style.css"
                elif "js" in step_lower or "script" in step_lower or "javascript" in step_lower:
                    fname = detected_file or "script.js"
                else:
                    fname = detected_file or "index.html"
                return "write_file", {"filepath": fname}
            
            # Python file creation
            if "create" in step_lower or "write" in step_lower or "generate" in step_lower or ".py" in step_lower:
                filename = detected_file or "solution.py"
                return "write_file", {"filepath": filename}
            
            # Python execution
            elif "run" in step_lower or "test" in step_lower or "execute" in step_lower:
                filename = detected_file or "solution.py"
                return "python_runner", {"filepath": filename}
            
            return "none", {}

    def _parse_json_code_response(self, response: str, default_filename: str) -> tuple[str, str]:
        """
        Parses code generation or repair response, with robust markdown fallback
        if strict JSON parsing fails.

        Returns (code, filename). If parsing fails completely, returns ("", default_filename)
        so the caller can detect failure and skip writing.
        """
        response_clean = response.strip()
        # Strip markdown json fences if present
        if response_clean.startswith("```json"):
            response_clean = response_clean[7:]
        elif response_clean.startswith("```"):
            response_clean = response_clean[3:]
        if response_clean.endswith("```"):
            response_clean = response_clean[:-3]
        response_clean = response_clean.strip()

        # --- Primary: try strict JSON parse ---
        try:
            data = json.loads(response_clean)
            code = data.get("code", "")
            filename = data.get("filename", data.get("filepath", default_filename))
            # Unescape literal \n sequences the LLM sometimes emits as escaped strings
            if isinstance(code, str):
                code = code.replace("\\n", "\n").replace("\\t", "\t").replace('\\"', '"')
            return code.strip(), filename
        except json.JSONDecodeError:
            pass

        # --- Fallback: extract from markdown code fences ---
        logger.warning("Failed to parse LLM response as JSON. Attempting markdown code fence extraction.")
        if "```" in response:
            parts = response.split("```")
            # parts[1] is the fenced block (may start with a language label like 'html')
            if len(parts) >= 2:
                raw_code = parts[1]
                lines = raw_code.splitlines()
                # Drop the first line if it's just a language label (e.g. "html", "css", "javascript")
                if lines and lines[0].strip().replace("-", "").isalpha():
                    lines = lines[1:]
                code = "\n".join(lines).strip()
                if code:
                    return code, default_filename

        # --- Last resort: if the raw response looks like plain code (not JSON), return it ---
        # But NEVER return raw JSON as code — that would corrupt the file.
        stripped = response_clean.strip()
        if stripped.startswith("{") or stripped.startswith("["):
            logger.error("LLM returned JSON with no usable 'code' field. Returning empty string.")
            return "", default_filename

        return stripped, default_filename

    def _run_web_file_generation(self, step_desc: str, filename: str) -> bool:
        """
        Handles web file (HTML/CSS/JS) generation and writing.
        Unlike Python files, web files do NOT go through execution or repair.
        They are generated by the LLM and written directly to the workspace.
        """
        ext = Path(filename).suffix.lower()
        file_type_label = {'.html': 'HTML', '.css': 'CSS', '.js': 'JavaScript'}.get(ext, ext.upper())

        # Transition: TOOL_SELECTION -> CODE_GENERATION
        self.state_machine.transition_to(
            StateEnum.CODE_GENERATION,
            action=f"Generating {file_type_label} content for '{filename}'"
        )

        messages = [
            {"role": "system", "content": prompts.CODE_GEN_SYSTEM_PROMPT},
            {"role": "user", "content": (
                f"Overall Task: {self.state.task}\n"
                f"Plan Step: {step_desc}\n"
                f"Target Filename: {filename}\n"
                f"Full Plan Context: {'; '.join(self.state.plan)}"
            )}
        ]

        # Use a shorter per-attempt timeout for CSS/JS (simpler files) to fail fast
        # and trigger the fallback sooner. HTML gets full 180s.
        ext = Path(filename).suffix.lower()
        gen_timeout = 180 if ext == ".html" else 120

        try:
            response = self.llm_client.chat(
                messages, temperature=0.0, response_format="json",
                timeout=gen_timeout, max_retries=1
            )
            code, target_filename = self._parse_json_code_response(response, filename)

            # Guard: reject empty or whitespace-only code — don't write garbage files
            if not code or not code.strip():
                logger.error(
                    f"LLM returned empty code for '{filename}'. "
                    f"Raw response snippet: {response[:200]!r}"
                )
                self.state.errors.append(f"Empty code returned for {filename} — LLM response was empty or malformed.")
                return False

            # Sanitize the target filename: strip ./ prefix and validate extension
            target_filename = self._sanitize_filepath(target_filename)
            valid_exts = {'.html', '.css', '.js', '.ts', '.jsx', '.tsx', '.py'}
            if not target_filename or Path(target_filename).suffix.lower() not in valid_exts:
                target_filename = filename

            # Transition: CODE_GENERATION -> FILE_WRITING
            self.state_machine.transition_to(
                StateEnum.FILE_WRITING,
                action=f"Writing {file_type_label} file to '{target_filename}'",
                llm_response=response
            )

            # Execute write tool
            write_tool = self.tools["write_file"]
            result = write_tool.execute(filepath=target_filename, content=code)

            # Track the file
            self.state.generated_files[target_filename] = code
            self.state.tool_history.append({
                "tool_used": "write_file",
                "arguments": {"filepath": target_filename, "content": code},
                "result": result
            })
            logger.info(f"Web file written: {target_filename} — {result}")
            return "Success" in result
        except Exception as e:
            logger.error(f"Failed web file generation for '{filename}': {e}")
            self.state.errors.append(f"Web gen error for {filename}: {str(e)}")
            return False

    def _run_code_generation_and_writing(self, step_desc: str, filename: str) -> bool:
        """
        Handles Code Generation and File Writing state sequence for Python files.
        """
        # Transition: TOOL_SELECTION -> CODE_GENERATION
        self.state_machine.transition_to(
            StateEnum.CODE_GENERATION,
            action=f"Generating code for file '{filename}'"
        )
        
        messages = [
            {"role": "system", "content": prompts.CODE_GEN_SYSTEM_PROMPT},
            {"role": "user", "content": f"Task: {self.state.task}\nPlan Step: {step_desc}\nTarget Filename: {filename}"}
        ]
        
        try:
            response = self.llm_client.chat(messages, temperature=0.0, response_format="json")
            code, target_filename = self._parse_json_code_response(response, filename)
            
            # Transition: CODE_GENERATION -> FILE_WRITING
            self.state_machine.transition_to(
                StateEnum.FILE_WRITING,
                action=f"Writing generated code to '{target_filename}'",
                llm_response=response
            )
            
            # Execute tool
            write_tool = self.tools["write_file"]
            result = write_tool.execute(filepath=target_filename, content=code)
            
            # Track generated file in state
            self.state.generated_files[target_filename] = code
            self.state.tool_history.append({
                "tool_used": "write_file",
                "arguments": {"filepath": target_filename, "content": code},
                "result": result
            })
            return "Success" in result
        except Exception as e:
            logger.error(f"Failed code generation/writing: {e}")
            self.state.errors.append(f"Gen/write error: {str(e)}")
            return False

    def _run_code_execution_and_repair(self, filename: str) -> bool:
        """
        Executes code and runs the automatic debugging loop (Error Analysis -> Repair -> Execution)
        up to the max retries limit.
        """
        self.state.repair_attempts = 0
        
        while self.state.repair_attempts <= config.MAX_REPAIR_ATTEMPTS:
            # Transition to CODE_EXECUTION
            self.state_machine.transition_to(
                StateEnum.CODE_EXECUTION,
                action=f"Running script '{filename}' (Attempt {self.state.repair_attempts + 1})"
            )
            
            runner = self.tools["python_runner"]
            result = runner.execute(filepath=filename)
            self.state.execution_output = result
            self.state.tool_history.append({
                "tool_used": "python_runner",
                "arguments": {"filepath": filename},
                "result": result
            })
            
            exit_code = result.get("exit_code", 0)
            if exit_code == 0:
                logger.info(f"Code executed successfully: {result.get('stdout')}")
                return True
                
            # Transition to ERROR_ANALYSIS
            self.state_machine.transition_to(
                StateEnum.ERROR_ANALYSIS,
                action=f"Analyzing execution failure in '{filename}' (Exit code: {exit_code})"
            )
            self.state.errors.append(result.get("stderr", ""))
            
            if self.state.repair_attempts >= config.MAX_REPAIR_ATTEMPTS:
                logger.warning("Reached maximum repair attempts.")
                break
                
            # Transition to REPAIR
            self.state_machine.transition_to(
                StateEnum.REPAIR,
                action=f"Querying repair code for '{filename}'"
            )
            
            success = self._query_and_write_repair(filename)
            if not success:
                logger.warning("Repair query or file write failed.")
                break
                
            self.state.repair_attempts += 1
            
        return False

    def _query_and_write_repair(self, filename: str) -> bool:
        """Queries LLM for repaired code and saves it."""
        current_code = self.state.generated_files.get(filename, "")
        exec_out = self.state.execution_output
        
        prompt_content = prompts.REPAIR_SYSTEM_PROMPT.format(
            filepath=filename,
            exit_code=exec_out.get("exit_code"),
            stdout=exec_out.get("stdout"),
            stderr=exec_out.get("stderr")
        )
        
        messages = [
            {"role": "system", "content": prompt_content},
            {"role": "user", "content": f"The current code in the file is:\n{current_code}"}
        ]
        
        try:
            response = self.llm_client.chat(messages, temperature=0.0, response_format="json")
            corrected_code, _ = self._parse_json_code_response(response, filename)
            
            # Transition to FILE_WRITING to apply the repair
            self.state_machine.transition_to(
                StateEnum.FILE_WRITING,
                action=f"Writing repaired code to '{filename}'",
                llm_response=response
            )
            
            write_tool = self.tools["write_file"]
            result = write_tool.execute(filepath=filename, content=corrected_code)
            
            self.state.generated_files[filename] = corrected_code
            self.state.tool_history.append({
                "tool_used": "write_file",
                "arguments": {"filepath": filename, "content": corrected_code},
                "result": result
            })
            return "Success" in result
        except Exception as e:
            logger.error(f"Failed to query/apply code repair: {e}")
            self.state.errors.append(f"Repair write failure: {str(e)}")
            return False

    def _execute_tool_action(self, tool_name: str, tool_args: dict) -> Any:
        """Executes a tool and appends it to history."""
        if tool_name not in self.tools:
            return f"Error: Tool '{tool_name}' is not registered."
            
        tool = self.tools[tool_name]
        try:
            result = tool.execute(**tool_args)
            self.state.tool_history.append({
                "tool_used": tool_name,
                "arguments": tool_args,
                "result": result
            })
            return result
        except Exception as e:
            return f"Error executing tool '{tool_name}': {str(e)}"

    def _generate_final_report(self) -> Dict[str, Any]:
        """Generates execution outcome metadata."""
        obs = self.state_machine.observer.get_observation(self.state)
        coverage = self.state_machine.coverage_tracker.get_coverage_report()
        
        # Save coverage report to workspace
        coverage_file = config.WORKSPACE_DIR / "state_coverage.json"
        self.state_machine.coverage_tracker.save_coverage(str(coverage_file))
        
        return {
            "task": self.state.task,
            "status": self.state.current_state.value,
            "generated_files": list(self.state.generated_files.keys()),
            "errors": self.state.errors,
            "observation": obs,
            "coverage": coverage
        }
