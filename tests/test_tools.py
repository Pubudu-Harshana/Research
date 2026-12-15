import pytest
import os
from pathlib import Path
from app.config import config
from app.tools.file_tools import ReadFile, WriteFile, EditFile, DeleteFile, ListDirectory, validate_and_resolve_path
from app.tools.executor_tools import PythonCodeRunner, TerminalCommandExecutor

def test_path_traversal_validation():
    # Attempting to access file outside workspace should raise ValueError
    dangerous_path = "../../../outside.txt"
    with pytest.raises(ValueError):
        validate_and_resolve_path(dangerous_path)

def test_file_tools_lifecycle():
    write_tool = WriteFile()
    read_tool = ReadFile()
    edit_tool = EditFile()
    delete_tool = DeleteFile()
    list_tool = ListDirectory()
    
    test_file = "test_lifecycle.txt"
    content = "Hello line 1\nHello line 2\n"
    
    # 1. Write file
    w_res = write_tool.execute(filepath=test_file, content=content)
    assert "Success" in w_res
    
    # 2. Read file
    r_res = read_tool.execute(filepath=test_file)
    assert r_res == content
    
    # 3. Edit file
    e_res = edit_tool.execute(
        filepath=test_file, 
        search_block="Hello line 2", 
        replace_block="Hello line modified"
    )
    assert "Success" in e_res
    
    r_res_2 = read_tool.execute(filepath=test_file)
    assert "Hello line modified" in r_res_2
    
    # 4. List directory
    l_res = list_tool.execute(dirpath="")
    assert "test_lifecycle.txt" in l_res
    
    # 5. Delete file
    d_res = delete_tool.execute(filepath=test_file)
    assert "Success" in d_res
    
    # Read deleted file
    r_res_3 = read_tool.execute(filepath=test_file)
    assert "does not exist" in r_res_3

def test_python_code_runner():
    write_tool = WriteFile()
    runner = PythonCodeRunner()
    delete_tool = DeleteFile()
    
    script_name = "test_script.py"
    code = "import sys\nprint('Script ran successfully')\nsys.exit(0)\n"
    
    write_tool.execute(filepath=script_name, content=code)
    
    result = runner.execute(filepath=script_name)
    assert result["exit_code"] == 0
    assert "Script ran successfully" in result["stdout"]
    
    # Clean up
    delete_tool.execute(filepath=script_name)

def test_terminal_executor_blocklist():
    executor = TerminalCommandExecutor()
    res = executor.execute("rm -rf /")
    assert res["exit_code"] == -4
    assert "Security restriction" in res["stderr"]
