import pytest
import os
from fastapi import HTTPException
from app.ui.server import get_index, get_files

@pytest.mark.anyio
async def test_get_index_endpoint():
    response = await get_index()
    assert response.status_code == 200
    # Verify index HTML content loaded successfully
    body = response.body.decode("utf-8")
    assert "Stateful AI Agent Dashboard" in body
    assert "svg-container" in body

@pytest.mark.anyio
async def test_get_files_endpoint():
    result = await get_files()
    assert isinstance(result, dict)
    assert "files" in result
    assert "memory" in result
    assert "coverage" in result
