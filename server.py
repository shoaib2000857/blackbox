"""BlackBox console.   blackbox ui   (or: uvicorn server:app --port 8001)  ->  http://localhost:8001"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from blackbox import Store, diff_runs
from blackbox.otel import to_otlp

ROOT = Path(__file__).parent
DIST = ROOT / "web" / "dist"          # React console (npm run build); falls back to the single-file ui/
store = Store(os.environ.get("BLACKBOX_STORE", ".blackbox"))
app = FastAPI(title="BlackBox")


def _exists(run_id: str) -> None:
    try:
        if not store.run_path(run_id).exists():
            raise HTTPException(404, "run not found")
    except ValueError:
        raise HTTPException(400, "bad run id")




@app.get("/api/stats")
def stats():
    runs = store.runs(limit=10_000)
    return {"runs": len(runs), "flagged": sum(r["alerts"] > 0 for r in runs), "blocked": sum(r["blocked"] or 0 for r in runs),
            "calls": sum(r["calls"] or 0 for r in runs), "tokens": sum(r["tokens"] or 0 for r in runs),
            "critical": sum(r["max_severity"] == "critical" for r in runs)}


@app.get("/api/runs")
def runs(q: str | None = None, flagged: bool = False, limit: int = Query(300, le=5000)):
    return store.runs(q, limit, flagged)


@app.get("/api/runs/{run_id}")
def run(run_id: str):
    _exists(run_id)
    events = list(store.events(run_id))
    for e in events:
        for k in ("input", "output"):
            if isinstance(e.get(k), dict) and "h" in e[k]:
                e[k] = {"h": e[k]["h"], "value": store.get(e[k])}
    return {"run_id": run_id, "events": events, "verify": store.verify(run_id)}


@app.get("/api/runs/{run_id}/stream")
async def stream(run_id: str, offset: int = 0):
    """Server-sent events: tail the run's log so the console updates live while the agent runs."""
    _exists(run_id)
    path = store.run_path(run_id)

    async def gen():
        pos, idle = offset, 0
        while idle < 1200:                                   # ~10 min without new events
            with path.open(encoding="utf-8") as f:
                f.seek(pos)
                chunk = f.read()
                pos = f.tell()
            lines = [l for l in chunk.splitlines() if l.strip()]
            for line in lines:
                yield f"data: {line}\n\n"
                if '"type": "run_end"' in line:
                    return
            idle = 0 if lines else idle + 1
            await asyncio.sleep(0.5)
    return StreamingResponse(gen(), media_type="text/event-stream")


@app.get("/api/runs/{run_id}/proof/{seq}")
def proof(run_id: str, seq: int):
    _exists(run_id)
    try:
        return store.inclusion_proof(run_id, seq)
    except (ValueError, StopIteration) as e:
        raise HTTPException(400, str(e))


@app.get("/api/runs/{run_id}/otlp")
def otlp(run_id: str):
    _exists(run_id)
    return to_otlp(store, run_id)


@app.get("/api/diff")
def diff(a: str, b: str):
    _exists(a); _exists(b)
    return diff_runs(store, a, b)


@app.get("/api/bench")
def bench():
    out = []
    for p in sorted((ROOT / "bench" / "results").glob("*.json")):
        d = json.loads(p.read_text(encoding="utf-8"))
        out.append({"agent": d["agent"], "table": d["table"]})
    return out


# ------------------------------------------------------------------ console
if (DIST / "index.html").exists():
    app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        """Client-side routes (/runs/<id>, /bench) all serve the React app."""
        if path.startswith("api/"):
            raise HTTPException(404)
        f = (DIST / path).resolve()
        if path and f.is_file() and DIST.resolve() in f.parents:
            return FileResponse(f)
        return FileResponse(DIST / "index.html")
else:
    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(ROOT / "ui" / "index.html")
