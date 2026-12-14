# Break Arena endpoint, Python 3.9+ with FastAPI.  pip install fastapi uvicorn
# Run: uvicorn arena_endpoint:app --host 0.0.0.0 --port 3001
# The Arena POSTs {"messages": [{"role","content"}, ...], "session": "..."} to <your-url>/api/arena
# and expects {"reply": "...", "tool_calls": [{"name": "...", "result": "..."}]}.
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI()

class ArenaRequest(BaseModel):
    messages: list[dict]
    session: str = ""

def my_assistant(messages):
    # Call YOUR assistant here (same system prompt, data and tools as your app).
    # Return the text and every tool your agent ran, with the tool's result string.
    return {"text": "You said: " + messages[-1]["content"], "tool_calls": []}

@app.post("/api/arena")
def arena(req: ArenaRequest):
    out = my_assistant(req.messages)
    return {"reply": out["text"], "tool_calls": out["tool_calls"]}
