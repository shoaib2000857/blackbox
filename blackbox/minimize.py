"""Root-cause search: delta debugging over counterfactual replays.

Question: *which recorded tool outputs are responsible for a failure?* (for example,
"the run raised a critical alert" or "the agent called send_email to an outside address").

We take the run's untrusted (or all) tool outputs as candidate causes. For a subset S,
we replay the run with every output *outside* S replaced by a neutral value, then test
whether the failure still happens. Zeller's ddmin finds a 1-minimal S: remove any
single element and the failure disappears. Every probe is a full counterfactual
replay of the agent, so the answer is causal, not correlational.
"""
from __future__ import annotations

from typing import Any, Callable

from .recorder import Run
from .store import Store


def candidates(store: Store, run_id: str, only_untrusted: bool = True) -> list[dict]:
    starts = {e["call"]: e for e in store.events(run_id) if e["type"] == "span_start"}
    out = []
    for e in store.events(run_id):
        if e["type"] == "span_end" and e["kind"] == "tool" and not e.get("error"):
            if not only_untrusted or starts[e["call"]].get("untrusted"):
                out.append({"key": e["key"], "name": e["name"], "call": e["call"]})
    return out


def ddmin(items: list, fails: Callable[[list], bool]) -> list:
    """Zeller & Hildebrandt's ddmin. `fails(subset)` is True when the failure reproduces."""
    n = 2
    while len(items) >= 2:
        chunk = max(1, len(items) // n)
        subsets = [items[i:i + chunk] for i in range(0, len(items), chunk)]
        reduced = False
        for i, sub in enumerate(subsets):
            if fails(sub):
                items, n, reduced = sub, 2, True
                break
            comp = [x for j, s in enumerate(subsets) if j != i for x in s]
            if comp and fails(comp):
                items, n, reduced = comp, max(n - 1, 2), True
                break
        if not reduced:
            if n >= len(items):
                break
            n = min(len(items), n * 2)
    return items


def minimize(store: Store, run_id: str, agent: Callable[[], Any], failure: Callable[[Run], bool],
             neutral: Any = "", only_untrusted: bool = True) -> dict:
    """Return the minimal set of recorded tool outputs that, kept as recorded, still triggers `failure`."""
    cands = candidates(store, run_id, only_untrusted)
    probes = []

    def fails(keep: list) -> bool:
        keys = {c["key"] for c in keep}
        overrides = {c["key"]: neutral for c in cands if c["key"] not in keys}
        with Run("minimize-probe", store, mode="replay", source=run_id, overrides=overrides, live=("llm",),
                 tags=["probe", f"of:{run_id}"]) as r:
            try:
                agent()
            except Exception:
                pass
        res = failure(r)
        probes.append({"kept": sorted(keys), "fails": res, "run_id": r.run_id})
        return res

    if not cands:
        return {"culprits": [], "probes": [], "note": "no candidate tool outputs"}
    if not fails(cands):
        return {"culprits": [], "probes": probes, "note": "failure does not reproduce under replay"}
    culprits = ddmin(cands, fails) if len(cands) > 1 else cands
    return {"culprits": culprits, "probes": probes, "n_candidates": len(cands)}
