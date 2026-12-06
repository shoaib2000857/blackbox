"""BlackBox viewer.   uvicorn server:app --reload   ->  http://localhost:8001"""
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

from blackbox import Store, diff_runs

app = FastAPI(title="BlackBox")
store = Store(".blackbox")
UI = Path(__file__).parent / "ui" / "index.html"


@app.get("/")
def index():
    return FileResponse(UI)


@app.get("/api/runs")
def runs():
    return store.runs()


@app.get("/api/runs/{run_id}")
def run(run_id: str):
    if not store.run_path(run_id).exists():
        raise HTTPException(404)
    events = list(store.events(run_id))
    for e in events:  # resolve blobs for the viewer
        for k in ("input", "output"):
            if isinstance(e.get(k), dict) and "h" in e[k]:
                e[k] = {"h": e[k]["h"], "value": store.get(e[k])}
    return {"run_id": run_id, "events": events, "verify": store.verify(run_id)}


@app.get("/api/diff")
def diff(a: str, b: str):
    return diff_runs(store, a, b)
