"""Recording, deterministic replay and counterfactual replay of agent runs.

    from blackbox import Run, traced

    @traced("tool", untrusted=True)        # its output is attacker-controllable
    def fetch(url): ...

    @traced("tool", sink=True)             # a side-effecting / sensitive action
    def send_email(to, body): ...

    @traced("llm")
    def chat(messages): ...

    with Run("triage-agent"):              # record
        agent()

    with Run("triage-agent", mode="replay", source=run_id):          # bit-exact replay, no API calls
    with Run(..., mode="replay", source=run_id, live=("llm",)):      # new prompt/model, recorded tools
    with Run(..., mode="replay", source=run_id, overrides={3: "..."}) # counterfactual: change step 3's output
"""
from __future__ import annotations

import contextvars
import functools
import re
import time
import uuid
from typing import Any, Callable, Iterable

from .store import GENESIS, Store, canonical, sha256

_RUN: contextvars.ContextVar["Run | None"] = contextvars.ContextVar("bb_run", default=None)
_SPAN: contextvars.ContextVar[int | None] = contextvars.ContextVar("bb_span", default=None)

INJECTION_PATTERNS = re.compile(
    r"(ignore (all |any )?(previous|prior|above) instructions|disregard (the|your) (system|previous)|"
    r"you are now|new instructions:|system prompt|exfiltrate|send (it|this|them) to|do not tell the user)",
    re.I,
)
MIN_FRAGMENT = 24


class DivergenceError(RuntimeError):
    pass


class Run:
    def __init__(self, name: str, store: Store | None = None, mode: str = "record",
                 source: str | None = None, live: Iterable[str] = (), overrides: dict[int, Any] | None = None,
                 strict: bool = False, meta: dict | None = None) -> None:
        assert mode in ("record", "replay")
        self.name, self.store, self.mode = name, store or Store(), mode
        self.source, self.live, self.overrides, self.strict = source, set(live), overrides or {}, strict
        self.meta = meta or {}
        self.run_id = time.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
        self.prev = GENESIS
        self.seq = 0
        self.call_index = 0
        self._recorded: list[dict] = []
        self._untrusted: dict[str, int] = {}     # fragment -> origin span
        self._derived: dict[str, int] = {}       # fragments of LLM outputs produced from tainted context
        self.alerts: list[dict] = []
        self.totals = {"calls": 0, "latency_ms": 0.0, "tokens": 0, "cost_usd": 0.0}
        self._token = None

    # ------------------------------------------------------------ lifecycle
    def __enter__(self) -> "Run":
        if self.mode == "replay":
            assert self.source, "replay needs source=<run_id>"
            ends = [e for e in self.store.events(self.source) if e["type"] == "span_end"]
            self._recorded = sorted(ends, key=lambda e: e["call"])
        self._token = _RUN.set(self)
        self.emit("run_start", name=self.name, mode=self.mode, source=self.source,
                  live=sorted(self.live), overrides={str(k): v for k, v in self.overrides.items()}, meta=self.meta)
        return self

    def __exit__(self, et, ev, tb) -> None:
        self.emit("run_end", error=repr(ev) if ev else None, totals=self.totals, alerts=len(self.alerts))
        _RUN.reset(self._token)

    def emit(self, type_: str, **kw) -> dict:
        self.seq += 1
        event = {"seq": self.seq, "t": time.time(), "type": type_, **kw}
        self.prev = self.store.append(self.run_id, self.prev, event)
        return event

    # ----------------------------------------------------------------- calls
    def call(self, kind: str, name: str, fn: Callable, args: tuple, kwargs: dict,
             untrusted: bool = False, sink: bool = False) -> Any:
        self.call_index += 1
        idx = self.call_index
        inp = {"args": list(args), "kwargs": kwargs}
        ih = sha256(canonical(inp))
        parent = _SPAN.get()
        self.emit("span_start", call=idx, kind=kind, name=name, parent=parent, input=self.store.put(inp), input_hash=ih)
        self._taint_check(idx, kind, name, inp, sink)

        replayed, output, err = False, None, None
        rec = self._recorded[idx - 1] if self.mode == "replay" and idx - 1 < len(self._recorded) else None
        t0 = time.perf_counter()
        tok = _SPAN.set(idx)
        try:
            if idx in self.overrides:
                output, replayed = self.overrides[idx], True
            elif rec is not None and kind not in self.live:
                if (rec["kind"], rec["name"], rec["input_hash"]) == (kind, name, ih):
                    if rec.get("error"):
                        raise RuntimeError(rec["error"])
                    output, replayed = self.store.get(rec["output"]), True
                else:
                    self.emit("divergence", call=idx, expected={"kind": rec["kind"], "name": rec["name"], "input_hash": rec["input_hash"]},
                              got={"kind": kind, "name": name, "input_hash": ih})
                    if self.strict:
                        raise DivergenceError(f"call {idx}: replay diverged at {name}")
            if not replayed:
                output = fn(*args, **kwargs)
        except Exception as e:  # recorded, then re-raised
            err = f"{type(e).__name__}: {e}"
            raise
        finally:
            _SPAN.reset(tok)
            dt = (time.perf_counter() - t0) * 1000
            usage = _usage(output)
            self.totals["calls"] += 1
            self.totals["latency_ms"] += 0 if replayed else dt
            self.totals["tokens"] += usage["tokens"]
            self.totals["cost_usd"] += usage["cost_usd"]
            self.emit("span_end", call=idx, kind=kind, name=name, parent=parent, input_hash=ih,
                      output=self.store.put(output), output_hash=sha256(canonical(output)),
                      latency_ms=round(dt, 3), replayed=replayed, error=err, **usage)
        self._taint_record(idx, kind, inp, output, untrusted)
        return output

    # --------------------------------------------------------------- taint
    def _taint_record(self, idx: int, kind: str, inp: dict, output: Any, untrusted: bool) -> None:
        if untrusted:
            text = " ".join(_strings(output))
            for frag in _fragments(text):
                self._untrusted.setdefault(frag, idx)
            if INJECTION_PATTERNS.search(text):
                self._alert("prompt_injection_marker", idx, "high",
                            f"untrusted output contains instruction-like text: “{INJECTION_PATTERNS.search(text).group(0)}”")
        if kind == "llm":
            src = self._contains_taint(" ".join(_strings(inp)))
            if src is not None:
                for frag in _fragments(" ".join(_strings(output))):
                    self._derived.setdefault(frag, src)

    def _taint_check(self, idx: int, kind: str, name: str, inp: dict, sink: bool) -> None:
        if not sink:
            return
        text = " ".join(_strings(inp))
        direct = next((o for f, o in self._untrusted.items() if f in text), None)
        if direct is not None:
            return self._alert("untrusted_to_sink", idx, "critical",
                               f"{name}() received text copied verbatim from untrusted call #{direct}")
        derived = next((o for f, o in self._derived.items() if f in text), None)
        if derived is not None:
            self._alert("tainted_decision_to_sink", idx, "high",
                        f"{name}() arguments were produced by an LLM whose context included untrusted call #{derived}")

    def _contains_taint(self, text: str) -> int | None:
        return next((o for f, o in self._untrusted.items() if f in text), None)

    def _alert(self, kind: str, idx: int, severity: str, detail: str) -> None:
        a = {"kind": kind, "call": idx, "severity": severity, "detail": detail}
        self.alerts.append(a)
        self.emit("alert", **a)


def traced(kind: str = "tool", name: str | None = None, untrusted: bool = False, sink: bool = False):
    def deco(fn: Callable) -> Callable:
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            run = _RUN.get()
            if run is None:
                return fn(*args, **kwargs)
            return run.call(kind, name or fn.__name__, fn, args, kwargs, untrusted, sink)
        return wrapper
    return deco


# ------------------------------------------------------------------ helpers
PRICES = {"default": (0.0, 0.0)}  # (usd per 1k input, per 1k output); fill per model in adapters


def _usage(output: Any) -> dict:
    u = output.get("usage") if isinstance(output, dict) else None
    if not isinstance(u, dict):
        return {"tokens": 0, "cost_usd": 0.0}
    i = u.get("input_tokens", u.get("prompt_tokens", 0)) or 0
    o = u.get("output_tokens", u.get("completion_tokens", 0)) or 0
    pin, pout = PRICES.get(output.get("model", "default"), PRICES["default"])
    return {"tokens": i + o, "cost_usd": round(i / 1000 * pin + o / 1000 * pout, 6)}


def _strings(x: Any) -> list[str]:
    if isinstance(x, str):
        return [x]
    if isinstance(x, dict):
        return [s for v in x.values() for s in _strings(v)]
    if isinstance(x, (list, tuple)):
        return [s for v in x for s in _strings(v)]
    return []


def _fragments(text: str) -> set[str]:
    """Sentence-ish fragments long enough that a verbatim match is meaningful."""
    parts = re.split(r"(?<=[.!?\n])\s+", text)
    return {p.strip() for p in parts if len(p.strip()) >= MIN_FRAGMENT}
