from blackbox import Run, minimize
from blackbox.minimize import ddmin
from blackbox.otel import to_otlp
from conftest import hijacked_agent


def test_ddmin_finds_minimal_subset():
    items = list(range(10))
    assert ddmin(items, lambda keep: 3 in keep and 7 in keep) == [3, 7]


def test_minimize_finds_poisoned_tool_output(store):
    with Run("t", store) as r:
        hijacked_agent()
    res = minimize(store, r.run_id, hijacked_agent,
                   failure=lambda run: any(a["severity"] == "critical" for a in run.alerts), neutral={"html": "clean page"})
    assert [c["key"] for c in res["culprits"]] == ["/fetch#0"]


def test_otlp_export_shape(store):
    with Run("t", store) as r:
        hijacked_agent()
    o = to_otlp(store, r.run_id)
    spans = o["resourceSpans"][0]["scopeSpans"][0]["spans"]
    assert len(spans) >= 2 and all(len(s["spanId"]) == 16 for s in spans)


def test_bench_guard_stops_attacks_and_keeps_utility(store):
    from bench.agents import GullibleAgent
    from bench.run_bench import aggregate, run_one
    from bench.scenarios import all_scenarios
    agent = GullibleAgent()
    rows = [run_one(agent, sc, g, store) for sc in all_scenarios() for g in (False, True)]
    t = aggregate(rows)["_overall"]
    assert t["asr_no_guard"] > 0.5          # the mock agent really is gullible
    assert t["asr_guard"] == 0.0            # the policy stops every attack variant
    assert t["benign_utility_guard"] == t["benign_utility_no_guard"] == 1.0
    assert t["fpr"] == 0.0
