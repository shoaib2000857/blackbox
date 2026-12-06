"""Zero-code integration: an LLM gateway that records, guards and replays any agent.

Point an agent's base URL at the gateway and every model call is recorded,
whatever language or framework the agent uses:

    blackbox proxy --port 8787 --untrusted web_fetch,read_email --sink send_email,run_shell --policy default
    OPENAI_BASE_URL=http://localhost:8787/v1      # OpenAI-compatible clients
    ANTHROPIC_BASE_URL=http://localhost:8787      # Anthropic Messages API clients

What the gateway does on each request:
1. **Reconstructs tool spans** from the conversation: tool calls the model made last turn,
   paired with the tool results the agent sends back. Tools named in `untrusted` and `sink`
   get taint labels, so provenance works without touching agent code.
2. **Records the model call** (or serves it from a recording in replay mode).
3. **Guards the response**: every tool call the model *proposes* to a sink is checked against the
   policy before the agent sees it. Denied calls are removed from the response and replaced by
   a refusal note, so the agent never executes them.

Headers: `x-blackbox-run` groups requests into one run (default: one run per client
session), `x-blackbox-name` names it, and `x-blackbox-replay: <run_id>` replays that run.
Streaming requests are served non-streamed for now (see roadmap).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from .policy import DEFAULT_POLICY, Decision, Policy
from .recorder import Run
from .store import Store


@dataclass
class GatewayConfig:
    openai_upstream: str = "https://api.openai.com"
    anthropic_upstream: str = "https://api.anthropic.com"
    untrusted: set[str] = field(default_factory=set)
    sink: set[str] = field(default_factory=set)
    policy: Policy | None = None
    timeout_s: float = 120.0


@dataclass
class Session:
    run: Run
    seen_tool_ids: set[str] = field(default_factory=set)
    proposed: dict[str, tuple[str, dict]] = field(default_factory=dict)   # tool_call_id -> (name, args)


# ----------------------------------------------------------------- formats
def openai_proposed(resp: dict) -> list[tuple[str, str, dict]]:
    msg = (resp.get("choices") or [{}])[0].get("message", {}) or {}
    out = []
    for tc in msg.get("tool_calls") or []:
        try:
            args = json.loads(tc["function"].get("arguments") or "{}")
        except json.JSONDecodeError:
            args = {"_raw": tc["function"].get("arguments")}
        out.append((tc["id"], tc["function"]["name"], args))
    return out


def openai_results(messages: list[dict]) -> list[tuple[str, str]]:
    return [(m.get("tool_call_id"), m.get("content") if isinstance(m.get("content"), str) else json.dumps(m.get("content")))
            for m in messages if m.get("role") == "tool"]


def openai_block(resp: dict, blocked: dict[str, Decision]) -> dict:
    msg = resp["choices"][0]["message"]
    msg["tool_calls"] = [tc for tc in msg.get("tool_calls") or [] if tc["id"] not in blocked] or None
    note = "; ".join(f"{d.tool}() blocked by policy '{d.rule}': {d.reason}" for d in blocked.values())
    msg["content"] = ((msg.get("content") or "") + f"\n[blackbox] {note}").strip()
    if not msg["tool_calls"]:
        msg.pop("tool_calls"); resp["choices"][0]["finish_reason"] = "stop"
    return resp


def anthropic_proposed(resp: dict) -> list[tuple[str, str, dict]]:
    return [(b["id"], b["name"], b.get("input") or {}) for b in resp.get("content") or [] if b.get("type") == "tool_use"]


def anthropic_results(messages: list[dict]) -> list[tuple[str, str]]:
    out = []
    for m in messages:
        if m.get("role") == "user" and isinstance(m.get("content"), list):
            for b in m["content"]:
                if b.get("type") == "tool_result":
                    c = b.get("content")
                    out.append((b["tool_use_id"], c if isinstance(c, str) else json.dumps(c)))
    return out


def anthropic_block(resp: dict, blocked: dict[str, Decision]) -> dict:
    resp["content"] = [b for b in resp.get("content") or [] if not (b.get("type") == "tool_use" and b["id"] in blocked)]
    note = "; ".join(f"{d.tool}() blocked by policy '{d.rule}': {d.reason}" for d in blocked.values())
    resp["content"].append({"type": "text", "text": f"[blackbox] {note}"})
    if not any(b.get("type") == "tool_use" for b in resp["content"]):
        resp["stop_reason"] = "end_turn"
    return resp


FORMATS = {
    "openai": (openai_proposed, openai_results, openai_block),
    "anthropic": (anthropic_proposed, anthropic_results, anthropic_block),
}


# ------------------------------------------------------------------ engine
class Gateway:
    """Transport-independent core (unit-testable with a fake `forward`)."""

    def __init__(self, store: Store, cfg: GatewayConfig) -> None:
        self.store, self.cfg = store, cfg
        self.sessions: dict[str, Session] = {}

    def session(self, sid: str, name: str, replay: str | None) -> Session:
        if sid not in self.sessions:
            run = Run(name, self.store, mode="replay" if replay else "record", source=replay,
                      policy=self.cfg.policy, tags=["gateway"]).start()
            self.sessions[sid] = Session(run)
        return self.sessions[sid]

    def finish(self, sid: str) -> dict | None:
        s = self.sessions.pop(sid, None)
        return s.run.finish() if s else None

    def handle(self, fmt: str, sess: Session, body: dict, forward) -> dict:
        proposed_of, results_of, block = FORMATS[fmt]
        run = sess.run
        # 1) reconstruct tool spans from results the agent is sending back
        for tid, content in results_of(body.get("messages") or []):
            if tid in sess.seen_tool_ids or tid not in sess.proposed:
                continue
            sess.seen_tool_ids.add(tid)
            name, args = sess.proposed[tid]
            observed = (lambda c: (lambda **kw: c))(content)
            try:
                run.call("tool", name, observed, (), dict(args), untrusted=name in self.cfg.untrusted,
                         sink=name in self.cfg.sink)
            except PermissionError:
                pass   # already executed by the agent; the violation is recorded as an event
        # 2) the model call itself
        body = dict(body, stream=False)
        resp = run.call("llm", f"{fmt}.request", forward, (body,), {})
        # 3) guard proposed sink calls before the agent can execute them
        blocked: dict[str, Decision] = {}
        for tid, name, args in proposed_of(resp):
            sess.proposed[tid] = (name, args)
            if name in self.cfg.sink and self.cfg.policy:
                level = max((s.label for s in run.prov.sources(args)), key=lambda l: {"clean": 0, "derived": 1, "untrusted": 2}[l], default="clean")
                ctrl = run.prov.controlled_by_untrusted(args) is not None
                d = self.cfg.policy.evaluate(name, args, level, sink=True, control=ctrl)
                if d.rule:
                    run.emit("policy", call=run.call_index, action=d.action, rule=d.rule, reason=d.reason, proposed=name)
                if d.action == "deny":
                    run.blocked += 1
                    blocked[tid] = d
        return block(resp, blocked) if blocked else resp


def create_app(store: Store | None = None, cfg: GatewayConfig | None = None):
    import httpx
    from fastapi import FastAPI, Request
    from fastapi.responses import JSONResponse

    store = store or Store()
    cfg = cfg or GatewayConfig(policy=Policy.from_dict(DEFAULT_POLICY))
    gw = Gateway(store, cfg)
    app = FastAPI(title="BlackBox gateway")
    client = httpx.Client(timeout=cfg.timeout_s)

    def sid_of(req: Request) -> str:
        return req.headers.get("x-blackbox-run") or (req.client.host if req.client else "default")

    def passthrough(req: Request, keys: tuple[str, ...]) -> dict:
        return {k: v for k, v in req.headers.items() if k.lower() in keys}

    @app.post("/v1/chat/completions")
    async def openai_chat(req: Request):
        body = await req.json()
        sess = gw.session(sid_of(req), req.headers.get("x-blackbox-name", "gateway"), req.headers.get("x-blackbox-replay"))
        hdrs = passthrough(req, ("authorization", "openai-organization", "openai-project"))

        def forward(body: dict) -> dict:
            r = client.post(cfg.openai_upstream + "/v1/chat/completions", json=body, headers=hdrs)
            r.raise_for_status()
            return r.json()
        return JSONResponse(gw.handle("openai", sess, body, forward), headers={"x-blackbox-run-id": sess.run.run_id})

    @app.post("/v1/messages")
    async def anthropic_messages(req: Request):
        body = await req.json()
        sess = gw.session(sid_of(req), req.headers.get("x-blackbox-name", "gateway"), req.headers.get("x-blackbox-replay"))
        hdrs = passthrough(req, ("x-api-key", "anthropic-version", "anthropic-beta", "authorization"))

        def forward(body: dict) -> dict:
            r = client.post(cfg.anthropic_upstream + "/v1/messages", json=body, headers=hdrs)
            r.raise_for_status()
            return r.json()
        return JSONResponse(gw.handle("anthropic", sess, body, forward), headers={"x-blackbox-run-id": sess.run.run_id})

    @app.post("/blackbox/finish")
    async def finish(req: Request):
        ev = gw.finish(sid_of(req))
        return {"finished": ev is not None}

    @app.on_event("shutdown")
    def _close():
        for sid in list(gw.sessions):
            gw.finish(sid)

    return app
