import os
from pathlib import Path
from typing import Any
from app.config import config
from app.tools.base import BaseTool

def validate_and_resolve_path(filepath: str) -> Path:
    """
    Ensures that the filepath resolves to a path inside the workspace.
    Raises ValueError if it attempts path traversal outside the workspace.
    """
    workspace = config.WORKSPACE_DIR.resolve()
    
    # Handle relative paths by placing them in workspace
    path = Path(filepath)
    if not path.is_absolute():
        path = workspace / path
        
    resolved_path = path.resolve()
    
    # Normalize paths to remove Windows extended-length prefix (\\?\)
    resolved_str = str(resolved_path).replace("\\\\?\\", "")
    workspace_str = str(workspace).replace("\\\\?\\", "")
    
    # Perform case-insensitive check on NT platforms, standard check otherwise
    if os.name == 'nt':
        if not resolved_str.lower().startswith(workspace_str.lower()):
            raise ValueError(
                f"Security violation: path '{filepath}' resolved to '{resolved_str}' "
                f"which is outside workspace directory '{workspace_str}'"
            )
    else:
        if not resolved_str.startswith(workspace_str):
            raise ValueError(
                f"Security violation: path '{filepath}' resolved to '{resolved_str}' "
                f"which is outside workspace directory '{workspace_str}'"
            )
            
    return resolved_path

class ReadFile(BaseTool):
    @property
    def name(self) -> str:
        return "read_file"

    @property
    def description(self) -> str:
        return "Reads the contents of a file within the workspace. Argument: 'filepath' (relative to workspace or absolute)."

    def execute(self, filepath: str) -> str:
        try:
            target = validate_and_resolve_path(filepath)
            if not target.exists():
                return f"Error: File '{filepath}' does not exist."
            if not target.is_file():
                return f"Error: '{filepath}' is not a file."
            with open(target, 'r', encoding='utf-8') as f:
                return f.read()
        except Exception as e:
            return f"Error reading file: {str(e)}"

class WriteFile(BaseTool):
    @property
    def name(self) -> str:
        return "write_file"

    @property
    def description(self) -> str:
        return "Writes content to a file within the workspace, creating parent directories if needed. Arguments: 'filepath', 'content'."

    def execute(self, filepath: str, content: str) -> str:
        try:
            target = validate_and_resolve_path(filepath)
            target.parent.mkdir(parents=True, exist_ok=True)
            with open(target, 'w', encoding='utf-8') as f:
                f.write(content)
            return f"Success: Wrote file to '{filepath}'."
        except Exception as e:
            return f"Error writing file: {str(e)}"

class EditFile(BaseTool):
    @property
    def name(self) -> str:
        return "edit_file"

    @property
    def description(self) -> str:
        return (
            "Edits a file in the workspace by replacing a target block of text with a replacement block. "
            "Arguments: 'filepath', 'search_block', 'replace_block'."
        )

    def execute(self, filepath: str, search_block: str, replace_block: str) -> str:
        try:
            target = validate_and_resolve_path(filepath)
            if not target.exists():
                return f"Error: File '{filepath}' does not exist."
            
            with open(target, 'r', encoding='utf-8') as f:
                content = f.read()
                
            if search_block not in content:
                return (
                    f"Error: The target block to replace was not found in '{filepath}'. "
                    f"Verify the exact whitespace and content of the block you are search for."
                )
            
            new_content = content.replace(search_block, replace_block, 1)
            with open(target, 'w', encoding='utf-8') as f:
                f.write(new_content)
                
            return f"Success: Edited '{filepath}'."
        except Exception as e:
            return f"Error editing file: {str(e)}"

class DeleteFile(BaseTool):
    @property
    def name(self) -> str:
        return "delete_file"

    @property
    def description(self) -> str:
        return "Deletes a file from the workspace. Argument: 'filepath'."

    def execute(self, filepath: str) -> str:
        try:
            target = validate_and_resolve_path(filepath)
            if not target.exists():
                return f"Error: File '{filepath}' does not exist."
            if not target.is_file():
                return f"Error: '{filepath}' is not a file."
            target.unlink()
            return f"Success: Deleted file '{filepath}'."
        except Exception as e:
            return f"Error deleting file: {str(e)}"

class ListDirectory(BaseTool):
    @property
    def name(self) -> str:
        return "list_directory"

    @property
    def description(self) -> str:
        return "Lists files and directories in a given path relative to workspace. Argument: 'dirpath' (optional, defaults to workspace root)."

    def execute(self, dirpath: str = "") -> str:
        try:
            target = validate_and_resolve_path(dirpath)
            if not target.exists():
                return f"Error: Directory '{dirpath}' does not exist."
            if not target.is_dir():
                return f"Error: '{dirpath}' is not a directory."
            
            entries = os.listdir(target)
            if not entries:
                return f"Directory '{dirpath}' is empty."
            
            result = []
            for entry in entries:
                entry_path = target / entry
                if entry_path.is_dir():
                    result.append(f"[DIR]  {entry}/")
                else:
                    size = entry_path.stat().st_size
                    result.append(f"[FILE] {entry} ({size} bytes)")
            return "\n".join(result)
        except Exception as e:
            return f"Error listing directory: {str(e)}"
