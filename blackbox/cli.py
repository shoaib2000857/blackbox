"""`blackbox` command-line interface.

  blackbox runs [-q text] [--flagged]      list recorded runs
  blackbox show <run>                      print the span tree with alerts and policy decisions
  blackbox verify <run>                    check the hash chain, Merkle root and signature
  blackbox prove <run> <seq>               Merkle inclusion proof for one event
  blackbox diff <a> <b>                    align two runs and show where they fork
  blackbox export <run> [--format otlp]    OpenTelemetry (GenAI semconv) JSON
  blackbox keygen / sign <run> --key k.pem Ed25519 signing of a run
  blackbox proxy --port 8787 [...]         recording + guarding LLM gateway (zero code changes)
  blackbox ui [--port 8001]                web console
  blackbox demo                            end-to-end story with a scripted agent (no API key)
  blackbox reindex                         rebuild the SQLite index from the logs
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .store import Store

C = {"critical": "\033[91m", "high": "\033[93m", "medium": "\033[96m", "dim": "\033[2m", "end": "\033[0m", "ok": "\033[92m"}


def _c(s, k):
    return f"{C[k]}{s}{C['end']}" if sys.stdout.isatty() else str(s)


def cmd_runs(st: Store, a):
    for r in st.runs(a.q, a.limit, a.flagged):
        sev = r["max_severity"] or ""
        print(f"{r['run_id']}  {r['name'][:34]:<34} {r['status']:<8} calls={r['calls']:<4} "
              f"alerts={r['alerts']:<3} blocked={r['blocked'] or 0:<3} {_c(sev, sev) if sev in C else ''}")


def cmd_show(st: Store, a):
    evs = list(st.events(a.run))
    depth = {}
    for e in evs:
        t = e["type"]
        if t == "span_start":
            depth[e["call"]] = depth.get(e["parent"], -1) + 1 if e.get("parent") else 0
            tag = {"untrusted": _c(" ⚠untrusted-in", "high"), "derived": _c(" ~derived-in", "medium")}.get(e.get("taint"), "")
            print(f"{'  ' * depth[e['call']]}#{e['call']:<3} {e['kind']:<4} {e['name']}{' [sink]' if e.get('sink') else ''}{tag}")
        elif t == "alert":
            print(f"{'  ' * (depth.get(e['call'], 0) + 1)}{_c('▲ ' + e['severity'].upper(), e['severity'])} {e['kind']}: {e['detail']}")
        elif t == "policy":
            print(f"{'  ' * (depth.get(e['call'], 0) + 1)}{_c('⛔ ' + e['action'], 'critical' if e['action'] == 'deny' else 'medium')} rule={e['rule']} ({e['reason']})")
        elif t == "divergence":
            print(f"  ⑂ divergence at {e['key']}")
        elif t == "run_end":
            print(_c(f"— {e['status']} · {e['totals']} · merkle {str(e.get('merkle_root'))[:16]}…", "dim"))


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="blackbox")
    ap.add_argument("--store", default=".blackbox")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("runs"); p.add_argument("-q"); p.add_argument("--flagged", action="store_true"); p.add_argument("--limit", type=int, default=50)
    p = sub.add_parser("show"); p.add_argument("run")
    p = sub.add_parser("verify"); p.add_argument("run")
    p = sub.add_parser("prove"); p.add_argument("run"); p.add_argument("seq", type=int)
    p = sub.add_parser("diff"); p.add_argument("a"); p.add_argument("b")
    p = sub.add_parser("export"); p.add_argument("run"); p.add_argument("--format", default="otlp")
    sub.add_parser("keygen")
    p = sub.add_parser("sign"); p.add_argument("run"); p.add_argument("--key", default="blackbox_ed25519.pem")
    p = sub.add_parser("proxy"); p.add_argument("--port", type=int, default=8787)
    p.add_argument("--untrusted", default=""); p.add_argument("--sink", default=""); p.add_argument("--policy", default="default")
    p.add_argument("--openai-upstream", default="https://api.openai.com"); p.add_argument("--anthropic-upstream", default="https://api.anthropic.com")
    p = sub.add_parser("ui"); p.add_argument("--port", type=int, default=8001)
    sub.add_parser("demo"); sub.add_parser("reindex")
    a = ap.parse_args(argv)
    st = Store(a.store)

    if a.cmd == "runs":
        cmd_runs(st, a)
    elif a.cmd == "show":
        cmd_show(st, a)
    elif a.cmd == "verify":
        v = st.verify(a.run)
        print(json.dumps(v, indent=2)); sys.exit(0 if v["ok"] else 1)
    elif a.cmd == "prove":
        from . import merkle
        pr = st.inclusion_proof(a.run, a.seq)
        print(json.dumps(pr | {"valid": merkle.verify(pr["event"]["hash"], pr["proof"], pr["root"])}, indent=2))
    elif a.cmd == "diff":
        from .diff import diff_runs
        d = diff_runs(st, a.a, a.b)
        print(f"similarity {d['similarity']}  first fork {d['first_fork']}")
        for r in d["rows"]:
            x, y = r["a"], r["b"]
            print(f"  {r['op']:<15} {(x or {}).get('name', '—'):<24} {(y or {}).get('name', '—')}")
    elif a.cmd == "export":
        from .otel import to_otlp
        print(json.dumps(to_otlp(st, a.run)))
    elif a.cmd == "keygen":
        from .store import generate_keypair
        priv, pub = generate_keypair()
        Path("blackbox_ed25519.pem").write_bytes(priv); Path("blackbox_ed25519.pub").write_bytes(pub)
        print("wrote blackbox_ed25519.pem (keep private) and blackbox_ed25519.pub")
    elif a.cmd == "sign":
        print(json.dumps(st.sign(a.run, Path(a.key).read_bytes()), indent=2))
    elif a.cmd == "proxy":
        import uvicorn
        from .policy import DEFAULT_POLICY, Policy
        from .proxy import GatewayConfig, create_app
        pol = None if a.policy == "none" else Policy.from_dict(DEFAULT_POLICY) if a.policy == "default" else Policy.load(a.policy)
        cfg = GatewayConfig(a.openai_upstream, a.anthropic_upstream, set(filter(None, a.untrusted.split(","))),
                            set(filter(None, a.sink.split(","))), pol)
        uvicorn.run(create_app(st, cfg), port=a.port)
    elif a.cmd == "ui":
        import os
        import uvicorn
        os.environ["BLACKBOX_STORE"] = a.store
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        uvicorn.run("server:app", port=a.port)
    elif a.cmd == "demo":
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        from examples.demo import main as demo
        demo(a.store)
    elif a.cmd == "reindex":
        print(f"indexed {st.reindex()} runs")


if __name__ == "__main__":
    main()
