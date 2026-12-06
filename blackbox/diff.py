"""Structural diff of two runs: where did the agent's behaviour fork?

Calls are aligned on their signature (kind, name, input_hash) with a
longest-matching-subsequence alignment, so an inserted retry or an extra tool
call doesn't misalign everything after it. Aligned calls with the same input but
a different output are flagged as nondeterminism, which is the root cause of most
"it worked yesterday" agent bugs.
"""
from __future__ import annotations

from difflib import SequenceMatcher

from .store import Store


def calls(store: Store, run_id: str) -> list[dict]:
    return [e for e in store.events(run_id) if e["type"] == "span_end"]


def diff_runs(store: Store, a: str, b: str) -> dict:
    ca, cb = calls(store, a), calls(store, b)
    sig = lambda c: (c["kind"], c["name"], c["input_hash"])
    sm = SequenceMatcher(a=[sig(c) for c in ca], b=[sig(c) for c in cb], autojunk=False)
    rows, first_fork, nondet = [], None, []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            for x, y in zip(ca[i1:i2], cb[j1:j2]):
                same = x["output_hash"] == y["output_hash"]
                rows.append({"op": "same" if same else "output_changed", "a": _brief(x), "b": _brief(y)})
                if not same:
                    nondet.append({"a_call": x["call"], "b_call": y["call"], "name": x["name"]})
                    first_fork = first_fork or {"a_call": x["call"], "b_call": y["call"], "why": "same input, different output"}
        else:
            first_fork = first_fork or {"a_call": ca[i1]["call"] if i1 < len(ca) else None,
                                        "b_call": cb[j1]["call"] if j1 < len(cb) else None, "why": tag}
            for k in range(max(i2 - i1, j2 - j1)):
                x = ca[i1 + k] if i1 + k < i2 else None
                y = cb[j1 + k] if j1 + k < j2 else None
                rows.append({"op": "removed" if y is None else "added" if x is None else "changed",
                             "a": _brief(x) if x else None, "b": _brief(y) if y else None})
    tot = lambda cs, k: round(sum(c.get(k, 0) or 0 for c in cs), 3)
    return {
        "a": a, "b": b, "similarity": round(sm.ratio(), 3), "first_fork": first_fork,
        "nondeterministic_calls": nondet, "rows": rows,
        "delta": {k: {"a": tot(ca, k), "b": tot(cb, k)} for k in ("latency_ms", "tokens", "cost_usd")},
    }


def _brief(c: dict) -> dict:
    return {k: c.get(k) for k in ("call", "kind", "name", "input_hash", "output_hash", "latency_ms", "tokens", "replayed", "error")}
