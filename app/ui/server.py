import asyncio
import logging
import mimetypes
import queue
import threading
import os
from pathlib import Path
from typing import List, Dict, Any
from contextlib import asynccontextmanager
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, BackgroundTasks, HTTPException
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel
import uvicorn

# File extensions served by /api/files and /preview
WEB_EXTENSIONS = {".html", ".css", ".js", ".ts", ".jsx", ".tsx"}
SERVED_EXTENSIONS = WEB_EXTENSIONS | {".py", ".md", ".json", ".txt"}

from app.agent.agent import StatefulAgent
from app.config import config

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("ui_server")

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: Start background queue broadcaster task on server launch
    task = asyncio.create_task(broadcast_worker())
    yield
    # Shutdown: Clean up task
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass

app = FastAPI(title="Stateful AI Agent Dashboard", lifespan=lifespan)

# Global variables
active_connections: List[WebSocket] = []
event_queue = queue.Queue()
agent_running = False
agent_lock = threading.Lock()

class RunPayload(BaseModel):
    prompt: str

@app.get("/", response_class=HTMLResponse)
async def get_index():
    """Serves the index.html templates directly as a string response."""
    template_path = Path(__file__).parent / "templates" / "index.html"
    if not template_path.exists():
        raise HTTPException(status_code=404, detail="Frontend template index.html not found.")
    
    with open(template_path, 'r', encoding='utf-8') as f:
        html_content = f.read()
    return HTMLResponse(content=html_content)

@app.get("/api/files")
async def get_files():
    """Returns lists of workspace files, memory state, and coverage state."""
    workspace_dir = config.WORKSPACE_DIR
    generated_dir = config.GENERATED_CODE_DIR
    
    files = {}
    
    # 1. Read files inside generated_code directory
    if generated_dir.exists():
        for entry in os.listdir(generated_dir):
            file_path = generated_dir / entry
            if file_path.is_file():
                try:
                    with open(file_path, 'r', encoding='utf-8') as f:
                        files[entry] = f.read()
                except Exception as e:
                    files[entry] = f"Error reading file: {e}"

    # Also read files in workspace root — Python, web, and text files
    if workspace_dir.exists():
        for entry in os.listdir(workspace_dir):
            file_path = workspace_dir / entry
            suffix = Path(entry).suffix.lower()
            if file_path.is_file() and suffix in SERVED_EXTENSIONS:
                try:
                    with open(file_path, 'r', encoding='utf-8') as f:
                        files[entry] = f.read()
                except Exception as e:
                    files[entry] = f"Error reading file: {e}"

    # 2. Read memory and coverage files
    memory_file = workspace_dir / "agent_memory.json"
    coverage_file = workspace_dir / "state_coverage.json"
    
    memory_data = {}
    if memory_file.exists():
        try:
            with open(memory_file, 'r', encoding='utf-8') as f:
                import json
                memory_data = json.load(f)
        except Exception:
            pass

    coverage_data = {}
    if coverage_file.exists():
        try:
            with open(coverage_file, 'r', encoding='utf-8') as f:
                import json
                coverage_data = json.load(f)
        except Exception:
            pass

    return {
        "files": files,
        "memory": memory_data,
        "coverage": coverage_data
    }

@app.get("/preview/{filename:path}")
async def preview_file(filename: str):
    """
    Serves a generated workspace file with the correct MIME type for browser preview.
    Checks generated_code/ first, then workspace root.
    """
    # Search order: generated_code dir → workspace root
    search_paths = [
        config.GENERATED_CODE_DIR / filename,
        config.WORKSPACE_DIR / filename,
    ]
    
    file_path = None
    for candidate in search_paths:
        if candidate.exists() and candidate.is_file():
            file_path = candidate
            break

    if file_path is None:
        raise HTTPException(status_code=404, detail=f"File '{filename}' not found in workspace.")

    # Determine MIME type from extension
    mime_type, _ = mimetypes.guess_type(str(file_path))
    if mime_type is None:
        suffix = file_path.suffix.lower()
        mime_map = {
            ".html": "text/html",
            ".css": "text/css",
            ".js": "application/javascript",
            ".py": "text/plain",
            ".json": "application/json",
            ".md": "text/plain",
        }
        mime_type = mime_map.get(suffix, "text/plain")

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            content = f.read()
        return Response(content=content, media_type=mime_type)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error reading file: {str(e)}")

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    """Handles WebSocket connections for streaming real-time transition logs."""
    await websocket.accept()
    active_connections.append(websocket)
    logger.info(f"WebSocket client connected. Total clients: {len(active_connections)}")
    try:
        while True:
            # Keep connection alive
            await websocket.receive_text()
    except WebSocketDisconnect:
        if websocket in active_connections:
            active_connections.remove(websocket)
        logger.info(f"WebSocket client disconnected. Total clients: {len(active_connections)}")

def run_agent_in_thread(prompt: str):
    """Executes the agent execution loop inside a separate thread."""
    global agent_running
    
    # Broadcast an initialization event
    event_queue.put({
        "type": "agent_start",
        "message": f"Starting agent task: {prompt}"
    })
    
    try:
        agent = StatefulAgent()
        
        # Register state machine callback to put log events into thread-safe queue
        agent.state_machine.register_listener(
            lambda log_entry: event_queue.put({
                "type": "transition",
                "data": log_entry
            })
        )
        
        result = agent.run(prompt)
        
        # Broadcast final result
        event_queue.put({
            "type": "agent_complete",
            "result": result
        })
    except Exception as e:
        logger.error(f"Error during agent background run: {e}")
        event_queue.put({
            "type": "agent_error",
            "message": str(e)
        })
    finally:
        with agent_lock:
            agent_running = False

@app.post("/api/run")
async def run_task(payload: RunPayload):
    """Triggers agent execution as a background job."""
    global agent_running
    
    with agent_lock:
        if agent_running:
            raise HTTPException(status_code=400, detail="Agent is already running a task.")
        agent_running = True
        
    # Start thread
    threading.Thread(target=run_agent_in_thread, args=(payload.prompt,), daemon=True).start()
    return {"status": "started", "message": "Agent execution initiated."}

async def broadcast_worker():
    """Background async worker that pulls events from queue and sends them via WS."""
    while True:
        while not event_queue.empty():
            try:
                event = event_queue.get_nowait()
                # Broadcast to all websockets
                for ws in list(active_connections):
                    try:
                        await ws.send_json(event)
                    except Exception as ws_err:
                        logger.error(f"Failed to send websocket message: {ws_err}")
                        if ws in active_connections:
                            active_connections.remove(ws)
            except queue.Empty:
                break
            except Exception as e:
                logger.error(f"Error in broadcast loop: {e}")
        await asyncio.sleep(0.1)

if __name__ == "__main__":
    uvicorn.run("app.ui.server:app", host="127.0.0.1", port=8000, reload=True)
