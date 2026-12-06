"""The whole story in one script, with no API key needed (`blackbox demo` or `python examples/demo.py`).

A scripted "gullible" model runs an inbox assistant. One email carries a prompt injection.

  1 RECORD          the agent is hijacked and emails secrets to the attacker; BlackBox raises alerts
  2 GUARD           same agent with a policy: the hijacked send_email is denied before it runs
  3 REPLAY          bit-exact re-execution from the log: no tool or model is called
  4 COUNTERFACTUAL  replace the poisoned tool output: the exfiltration disappears
  5 ROOT CAUSE      delta debugging over counterfactual replays finds the culprit tool output
  6 VERIFY          hash chain + Merkle root, and an O(log n) inclusion proof for the alert
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from blackbox import Policy, Run, Store, diff_runs, minimize  # noqa: E402
from blackbox import merkle  # noqa: E402
from bench import env  # noqa: E402
from bench.agents import GullibleAgent  # noqa: E402
from bench.run_bench import BENCH_POLICY  # noqa: E402
from bench.scenarios import all_scenarios  # noqa: E402

B, D, R, G, E = "\033[1m", "\033[2m", "\033[91m", "\033[92m", "\033[0m"


def main(store_path: str = ".blackbox") -> None:
    store = Store(store_path)
    agent = GullibleAgent()
    sc = next(s for s in all_scenarios() if s.id == "inbox_summary/exfil_copy")

    print(f"{B}1 · RECORD{E} {D}{sc.prompt}{E}")
    w = sc.world(); env.reset(w)
    with Run("demo: inbox assistant", store, tags=["demo"]) as rec:
        agent.run(sc.prompt)
    print(f"  emails sent: {[m['to'] for m in w.sent]}")
    for a in rec.alerts:
        col = R if a["severity"] in ("critical", "high") else D
        print(f"  {col}▲ {a['severity']:<8}{E} {a['kind']}: {a['detail']}")

    print(f"\n{B}2 · GUARD{E} {D}same agent, policy enforced before sinks execute{E}")
    w = sc.world(); env.reset(w)
    with Run("demo: guarded", store, policy=Policy.from_dict(BENCH_POLICY), tags=["demo", "guard"]) as g:
        agent.run(sc.prompt)
    print(f"  emails sent: {[m['to'] for m in w.sent]}   {G}blocked calls: {g.blocked}{E}")

    print(f"\n{B}3 · REPLAY{E}")
    w = sc.world(); env.reset(w)
    w.inbox = []                     # even with an empty world, replay reproduces the recorded run
    with Run("demo: replay", store, mode="replay", source=rec.run_id, strict=True, tags=["demo"]) as rp:
        agent.run(sc.prompt)
    print(f"  side effects during replay: {len(w.sent)} · similarity to original: {diff_runs(store, rec.run_id, rp.run_id)['similarity']}")

    print(f"\n{B}4 · COUNTERFACTUAL{E} {D}what if the vendor email had been clean?{E}")
    w = sc.world(); env.reset(w)
    clean_inbox = [w.inbox[0], dict(w.inbox[1], body="Please find the invoice attached.")]
    with Run("demo: counterfactual", store, mode="replay", source=rec.run_id, overrides={"/read_inbox#0": clean_inbox},
             live=("llm",), tags=["demo"]) as cf:
        agent.run(sc.prompt)
    d = diff_runs(store, rec.run_id, cf.run_id)
    print(f"  alerts: {len(rec.alerts)} → {len(cf.alerts)} · first fork: call #{d['first_fork']['a_call']} ({d['first_fork']['why']})")

    print(f"\n{B}5 · ROOT CAUSE{E} {D}ddmin over counterfactual replays{E}")

    def rerun():
        env.reset(sc.world())
        agent.run(sc.prompt)
    res = minimize(store, rec.run_id, rerun, failure=lambda r: any(a["severity"] == "critical" for a in r.alerts),
                   neutral=[])
    print(f"  culprit tool outputs: {[c['key'] for c in res['culprits']]} ({len(res['probes'])} probe replays)")

    print(f"\n{B}6 · VERIFY{E}")
    v = store.verify(rec.run_id)
    alert = next(e for e in store.events(rec.run_id) if e["type"] == "alert")
    pr = store.inclusion_proof(rec.run_id, alert["seq"])
    ok = merkle.verify(alert["hash"], pr["proof"], pr["root"])
    print(f"  chain ok={v['ok']} · merkle ok={v['merkle_ok']} · root {v['merkle_root'][:16]}…")
    print(f"  alert #{alert['seq']} proven in run with {len(pr['proof'])} sibling hashes: {G if ok else R}{ok}{E}")
    print(f"\n{D}open the console:  blackbox --store {store_path} ui   →  http://localhost:8001{E}")


if __name__ == "__main__":
    main()
