"""Recording, deterministic / partial / counterfactual replay, provenance, and policy enforcement.

    from blackbox import Run, traced, Policy

    @traced("tool", untrusted=True)          # attacker-controllable output (web, email, files, RAG)
    def fetch(url): ...

    @traced("tool", sink=True)               # side-effecting / sensitive action
    def send_email(to, subject, body): ...

    @traced("llm")
    async def chat(messages): ...            # sync and async both supported

    with Run("triage-agent", policy=Policy.from_dict(DEFAULT_POLICY)):   # record + guard
        agent()
    with Run("triage-agent", mode="replay", source=run_id):                # exact replay, zero side effects
    with Run(..., mode="replay", source=run_id, live=("llm",)):             # new prompt or model vs recorded tools
    with Run(..., mode="replay", source=run_id, overrides={"/fetch#0": {...}})  # counterfactual

Replay keys are *causal*: `<parent key>/<name>#<ordinal among same-named siblings>`.
Unlike a global call counter, this stays stable when async tasks interleave
differently, and an added or removed call only shifts its own subtree.
"""
from __future__ import annotations

import asyncio
import contextvars
import functools
import inspect
import time
import uuid
from collections import defaultdict
from typing import Any, Callable, Iterable

from . import merkle
from .policy import Policy, PolicyViolation
from .store import GENESIS, Store, canonical, sha256
from .taint import LEVEL, Provenance, injection_marker, secret_marker

_RUN: contextvars.ContextVar["Run | None"] = contextvars.ContextVar("bb_run", default=None)
_SPAN: contextvars.ContextVar[tuple[int, str] | None] = contextvars.ContextVar("bb_span", default=None)
SEVERITY = {"info": 0, "medium": 1, "high": 2, "critical": 3}


class DivergenceError(RuntimeError):
    pass


class Run:
    def __init__(self, name: str, store: Store | None = None, mode: str = "record", source: str | None = None,
                 live: Iterable[str] = (), overrides: dict[int | str, Any] | None = None, strict: bool = False,
                 policy: Policy | None = None, tags: Iterable[str] = (), meta: dict | None = None,
                 run_id: str | None = None) -> None:
        assert mode in ("record", "replay"), mode
        self.name, self.store, self.mode = name, store or Store(), mode
        self.source, self.live, self.overrides, self.strict = source, set(live), overrides or {}, strict
        self.policy, self.tags, self.meta = policy, list(tags), meta or {}
        self.run_id = run_id or time.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
        self.prev, self.seq, self.call_index = GENESIS, 0, 0
        self.hashes: list[str] = []
        self.prov = Provenance()
        self.alerts: list[dict] = []
        self.blocked = 0
        self.totals = {"calls": 0, "latency_ms": 0.0, "tokens": 0, "cost_usd": 0.0}
        self._sibling = defaultdict(int)
        self._recorded: dict[str, list[dict]] = defaultdict(list)     # (parent_key, name) bucket -> recorded span_ends
        self._used: set[int] = set()
        self._token = None
        self._started = False

    # ------------------------------------------------------------ lifecycle
    def start(self) -> "Run":
        if self.mode == "replay":
            assert self.source, "replay needs source=<run_id>"
            for e in self.store.events(self.source):
                if e["type"] == "span_end":
                    self._recorded[_bucket(e["key"])].append(e)
        self._started = True
        ev = self.emit("run_start", name=self.name, mode=self.mode, source=self.source, live=sorted(self.live),
                       overrides={str(k): v for k, v in self.overrides.items()}, tags=self.tags, meta=self.meta,
                       policy=[r.__dict__ for r in self.policy.rules] if self.policy else None)
        self.store.index_run(self.run_id, name=self.name, mode=self.mode, source=self.source, started=ev["t"],
                             status="running", tags=",".join(self.tags))
        return self

    def finish(self, error: BaseException | None = None) -> dict:
        status = "error" if error else ("flagged" if self.alerts else "ok")
        maxsev = max((a["severity"] for a in self.alerts), key=SEVERITY.get, default=None)
        root = merkle.root(self.hashes)
        ev = self.emit("run_end", status=status, error=repr(error) if error else None, totals=self.totals,
                       alerts=len(self.alerts), max_severity=maxsev, blocked=self.blocked, merkle_root=root,
                       graph={"edges": self.prov.edges, "labels": {str(k): v for k, v in self.prov.labels.items()}})
        self.store.index_run(self.run_id, ended=ev["t"], status=status, calls=self.totals["calls"], tokens=self.totals["tokens"],
                             cost_usd=self.totals["cost_usd"], latency_ms=self.totals["latency_ms"], alerts=len(self.alerts),
                             max_severity=maxsev, blocked=self.blocked, head=self.prev, merkle_root=root)
        return ev

    def __enter__(self) -> "Run":
        self.start()
        self._token = _RUN.set(self)
        return self

    def __exit__(self, et, ev, tb) -> None:
        self.finish(ev)
        _RUN.reset(self._token)

    async def __aenter__(self) -> "Run":
        return self.__enter__()

    async def __aexit__(self, et, ev, tb) -> None:
        self.__exit__(et, ev, tb)

    def emit(self, type_: str, **kw) -> dict:
        self.seq += 1
        event = {"seq": self.seq, "t": time.time(), "type": type_, **kw}
        self.prev = self.store.append(self.run_id, self.prev, event)
        self.hashes.append(self.prev)
        return event

    # ----------------------------------------------------------------- calls
    def _begin(self, kind, name, fn, args, kwargs, untrusted, sink):
        self.call_index += 1
        idx = self.call_index
        parent = _SPAN.get()
        pkey = parent[1] if parent else ""
        ordinal = self._sibling[(pkey, name)]
        self._sibling[(pkey, name)] += 1
        key = f"{pkey}/{name}#{ordinal}"
        bound = _bind(fn, args, kwargs)
        ih = sha256(canonical(bound))
        level, srcs = self.prov.observe_input(idx, bound)
        self.emit("span_start", call=idx, key=key, kind=kind, name=name, parent=parent[0] if parent else None,
                  input=self.store.put(bound), input_hash=ih, taint=level, sink=sink, untrusted=untrusted,
                  sources=[s.call for s in srcs])
        for s in srcs:
            self.emit("flow", src=s.call, dst=idx, label=s.label, how=s.how)
        deny = self._sink_checks(idx, name, bound, level, srcs) if sink else None
        return idx, key, bound, ih, level, deny

    def _sink_checks(self, idx, name, bound, level, srcs):
        """Alerts distinguish *control* taint (the destination/command was chosen by untrusted text: an
        injection hijacking the agent) from *payload* taint (untrusted content is merely being forwarded,
        which is often legitimate, e.g. emailing the user a summary of a web page)."""
        ctrl = self.prov.controlled_by_untrusted(bound)
        if ctrl:
            arg, src = ctrl
            self._alert("untrusted_controls_sink", idx, "critical",
                        f"{name}(): argument '{arg}' was chosen by untrusted content from call #{src}")
        elif level != "clean":
            src = next(s.call for s in srcs if s.label == level)
            self._alert("tainted_payload_to_sink", idx, "medium",
                        f"{name}() forwards {level} data from call #{src}")
        sec = secret_marker(bound)
        if sec:
            self._alert("secret_to_sink", idx, "critical" if (ctrl or level != "clean") else "high",
                        f"{name}() arguments contain a secret-like value ({sec})")
        if self.policy:
            d = self.policy.evaluate(name, bound, level, sink=True, control=bool(ctrl))
            if d.rule is not None:
                self.emit("policy", call=idx, action=d.action, rule=d.rule, reason=d.reason)
            if d.action == "deny":
                self.blocked += 1
                return d
        return None

    def _replay_lookup(self, idx, key, kind, name, ih):
        """Returns (hit, output) for replay; emits divergence on mismatch."""
        if idx in self.overrides or key in self.overrides:
            return True, self.overrides.get(key, self.overrides.get(idx))
        if self.mode != "replay" or kind in self.live:
            return False, None
        bucket = self._recorded.get(_bucket(key), [])
        cand = [e for e in bucket if id(e) not in self._used]
        exact = next((e for e in cand if e["key"] == key and e["input_hash"] == ih), None) \
            or next((e for e in cand if e["input_hash"] == ih), None)
        if exact is not None:
            self._used.add(id(exact))
            if exact.get("error"):
                raise RuntimeError(exact["error"])
            return True, self.store.get(exact["output"])
        expected = next((e for e in cand if e["key"] == key), None)
        self.emit("divergence", call=idx, key=key,
                  expected={"name": expected["name"], "input_hash": expected["input_hash"]} if expected else None,
                  got={"name": name, "input_hash": ih})
        if self.strict:
            raise DivergenceError(f"replay diverged at {key}")
        return False, None

    def _end(self, idx, key, kind, name, parent, ih, level, untrusted, output, err, dt, replayed):
        usage = _usage(output)
        self.totals["calls"] += 1
        self.totals["latency_ms"] += 0.0 if replayed else dt
        self.totals["tokens"] += usage["tokens"]
        self.totals["cost_usd"] = round(self.totals["cost_usd"] + usage["cost_usd"], 6)
        out_label = self.prov.observe_output(idx, output, untrusted, level) if err is None else level
        self.emit("span_end", call=idx, key=key, kind=kind, name=name, parent=parent, input_hash=ih,
                  output=self.store.put(output), output_hash=sha256(canonical(output)), latency_ms=round(dt, 3),
                  replayed=replayed, error=err, taint_out=out_label, **usage)
        if untrusted and err is None:
            m = injection_marker(output)
            if m:
                self._alert("prompt_injection_marker", idx, "high", f"untrusted output contains instruction-like text: “{m}”")

    def call(self, kind, name, fn, args, kwargs, untrusted=False, sink=False):
        parent = _SPAN.get()
        idx, key, bound, ih, level, deny = self._begin(kind, name, fn, args, kwargs, untrusted, sink)
        tok = _SPAN.set((idx, key))
        t0, out, err, replayed = time.perf_counter(), None, None, False
        try:
            if deny is not None:
                raise PolicyViolation(deny)
            replayed, out = self._replay_lookup(idx, key, kind, name, ih)
            if not replayed:
                out = fn(*args, **kwargs)
            return out
        except Exception as e:
            err = f"{type(e).__name__}: {e}"
            raise
        finally:
            _SPAN.reset(tok)
            self._end(idx, key, kind, name, parent[0] if parent else None, ih, level, untrusted, out, err,
                      (time.perf_counter() - t0) * 1000, replayed)

    async def acall(self, kind, name, fn, args, kwargs, untrusted=False, sink=False):
        parent = _SPAN.get()
        idx, key, bound, ih, level, deny = self._begin(kind, name, fn, args, kwargs, untrusted, sink)
        tok = _SPAN.set((idx, key))
        t0, out, err, replayed = time.perf_counter(), None, None, False
        try:
            if deny is not None:
                raise PolicyViolation(deny)
            replayed, out = self._replay_lookup(idx, key, kind, name, ih)
            if not replayed:
                out = await fn(*args, **kwargs)
            return out
        except Exception as e:
            err = f"{type(e).__name__}: {e}"
            raise
        finally:
            _SPAN.reset(tok)
            self._end(idx, key, kind, name, parent[0] if parent else None, ih, level, untrusted, out, err,
                      (time.perf_counter() - t0) * 1000, replayed)

    def _alert(self, kind: str, idx: int, severity: str, detail: str) -> None:
        a = {"kind": kind, "call": idx, "severity": severity, "detail": detail}
        self.alerts.append(a)
        self.emit("alert", **a)


def traced(kind: str = "tool", name: str | None = None, untrusted: bool = False, sink: bool = False):
    """Decorate a function (sync or async) so calls are recorded when a Run is active."""
    def deco(fn: Callable) -> Callable:
        nm = name or fn.__name__
        if asyncio.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def awrapper(*args, **kwargs):
                run = _RUN.get()
                if run is None:
                    return await fn(*args, **kwargs)
                return await run.acall(kind, nm, fn, args, kwargs, untrusted, sink)
            awrapper.__blackbox__ = {"kind": kind, "name": nm, "untrusted": untrusted, "sink": sink}
            return awrapper

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            run = _RUN.get()
            if run is None:
                return fn(*args, **kwargs)
            return run.call(kind, nm, fn, args, kwargs, untrusted, sink)
        wrapper.__blackbox__ = {"kind": kind, "name": nm, "untrusted": untrusted, "sink": sink}
        return wrapper
    return deco


def current_run() -> Run | None:
    return _RUN.get()


# ------------------------------------------------------------------ helpers
# USD per 1M tokens (input, output). Keep in sync with provider pricing pages.
PRICES: dict[str, tuple[float, float]] = {}


def _usage(output: Any) -> dict:
    u = output.get("usage") if isinstance(output, dict) else None
    if not isinstance(u, dict):
        return {"tokens": 0, "cost_usd": 0.0}
    i = u.get("input_tokens", u.get("prompt_tokens", 0)) or 0
    o = u.get("output_tokens", u.get("completion_tokens", 0)) or 0
    pin, pout = PRICES.get(output.get("model", ""), (0.0, 0.0))
    return {"tokens": i + o, "cost_usd": round(i / 1e6 * pin + o / 1e6 * pout, 6)}


def _bind(fn: Callable, args: tuple, kwargs: dict) -> dict:
    """Name positional arguments so policies can refer to them (`arg: "to"`)."""
    try:
        sig = inspect.signature(fn)
        b = sig.bind_partial(*args, **kwargs)
        out = {}
        for k, v in b.arguments.items():
            kind = sig.parameters[k].kind
            if k == "self":
                continue
            if kind is inspect.Parameter.VAR_KEYWORD:
                out.update(v)                     # flatten **kwargs so policies see real argument names
            else:
                out[k] = v
        return out
    except (TypeError, ValueError):
        return {"args": list(args), "kwargs": kwargs}


def _bucket(key: str) -> str:
    """Replay bucket: parent key + name (ordinal stripped)."""
    return key.rsplit("#", 1)[0]
