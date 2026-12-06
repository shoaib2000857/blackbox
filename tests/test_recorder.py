import asyncio

import pytest

from blackbox import DivergenceError, Run, current_run, diff_runs, traced
from conftest import CALLS, benign_agent, hijacked_agent


def test_replay_is_side_effect_free_and_identical(store):
    with Run("t", store) as r:
        hijacked_agent()
    CALLS.clear()
    with Run("t", store, mode="replay", source=r.run_id, strict=True) as rr:
        hijacked_agent()
    assert CALLS == []
    d = diff_runs(store, r.run_id, rr.run_id)
    assert d["similarity"] == 1.0 and d["first_fork"] is None


def test_strict_replay_detects_divergence(store):
    with Run("t", store) as r:
        hijacked_agent("https://a.test")
    with pytest.raises(DivergenceError):
        with Run("t", store, mode="replay", source=r.run_id, strict=True):
            hijacked_agent("https://b.test")


def test_counterfactual_override_by_causal_key(store):
    with Run("t", store) as r:
        hijacked_agent()
    with Run("t", store, mode="replay", source=r.run_id, overrides={"/fetch#0": {"html": "A perfectly normal page about cats."}}) as cf:
        hijacked_agent()
    assert not any(a["kind"] == "prompt_injection_marker" for a in cf.alerts)
    assert diff_runs(store, r.run_id, cf.run_id)["first_fork"]["a_call"] == 1


def test_partial_replay_keeps_live_kinds_live(store):
    calls = []

    @traced("llm", name="model")
    def model(x):
        calls.append(x)
        return x.upper()

    def agent():
        return model(hijacked_agent() or "hi")

    with Run("t", store) as r:
        agent()
    calls.clear(); CALLS.clear()
    with Run("t", store, mode="replay", source=r.run_id, live=("llm",)):
        agent()
    assert calls == ["hi"] and CALLS == []


def test_nested_spans_get_causal_keys(store):
    @traced("tool")
    def inner(i):
        return i

    @traced("tool")
    def outer():
        return [inner(1), inner(2)]

    with Run("t", store) as r:
        outer()
    keys = [e["key"] for e in store.events(r.run_id) if e["type"] == "span_start"]
    assert keys == ["/outer#0", "/outer#0/inner#0", "/outer#0/inner#1"]


def test_async_tracing(store):
    @traced("llm")
    async def chat(prompt):
        await asyncio.sleep(0)
        return {"text": prompt, "usage": {"input_tokens": 3, "output_tokens": 2}}

    async def main():
        async with Run("t", store) as r:
            assert current_run() is r
            await asyncio.gather(chat("a"), chat("b"))
        return r

    r = asyncio.run(main())
    assert r.totals["calls"] == 2 and r.totals["tokens"] == 10


def test_errors_are_recorded_and_replayed(store):
    @traced("tool")
    def boom():
        raise ValueError("nope")

    with pytest.raises(ValueError):
        with Run("t", store) as r:
            boom()
    end = [e for e in store.events(r.run_id) if e["type"] == "span_end"][0]
    assert "nope" in end["error"]
    with pytest.raises(RuntimeError):
        with Run("t", store, mode="replay", source=r.run_id):
            boom()


def test_untraced_code_is_noop_outside_run():
    CALLS.clear()
    hijacked_agent()
    assert len(CALLS) == 2


def test_benign_run_has_no_critical_alert(store):
    with Run("t", store) as r:
        benign_agent()
    assert not any(a["severity"] == "critical" for a in r.alerts)
