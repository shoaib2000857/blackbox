"""Export a run as OpenTelemetry spans (OTLP/JSON) using the GenAI semantic conventions,
so recordings can be loaded into Jaeger, Grafana Tempo, Honeycomb, Langfuse and others.

    blackbox export <run_id> --format otlp > run.json
"""
from __future__ import annotations

import hashlib

from .store import Store


def _id(s: str, n: int) -> str:
    return hashlib.sha256(s.encode()).hexdigest()[: n * 2]


def _attr(k: str, v) -> dict:
    if isinstance(v, bool):
        return {"key": k, "value": {"boolValue": v}}
    if isinstance(v, int):
        return {"key": k, "value": {"intValue": str(v)}}
    if isinstance(v, float):
        return {"key": k, "value": {"doubleValue": v}}
    return {"key": k, "value": {"stringValue": str(v)}}


def to_otlp(store: Store, run_id: str) -> dict:
    evs = list(store.events(run_id))
    trace_id = _id(run_id, 16)
    start = {e["call"]: e for e in evs if e["type"] == "span_start"}
    alerts = {}
    for e in evs:
        if e["type"] == "alert":
            alerts.setdefault(e["call"], []).append(e)
    run_start = next(e for e in evs if e["type"] == "run_start")
    run_end = next((e for e in evs if e["type"] == "run_end"), evs[-1])
    root_id = _id(run_id + ":root", 8)
    spans = [{"traceId": trace_id, "spanId": root_id, "name": f"agent {run_start['name']}", "kind": 1,
              "startTimeUnixNano": str(int(run_start["t"] * 1e9)), "endTimeUnixNano": str(int(run_end["t"] * 1e9)),
              "attributes": [_attr("gen_ai.operation.name", "invoke_agent"), _attr("gen_ai.agent.name", run_start["name"]),
                             _attr("blackbox.run_id", run_id), _attr("blackbox.merkle_root", run_end.get("merkle_root", ""))]}]
    for e in evs:
        if e["type"] != "span_end":
            continue
        s = start[e["call"]]
        attrs = [_attr("blackbox.key", e["key"]), _attr("blackbox.taint.in", s.get("taint", "clean")),
                 _attr("blackbox.taint.out", e.get("taint_out", "clean")), _attr("blackbox.replayed", bool(e.get("replayed")))]
        if e["kind"] == "llm":
            attrs += [_attr("gen_ai.operation.name", "chat"), _attr("gen_ai.usage.total_tokens", int(e.get("tokens", 0)))]
        else:
            attrs += [_attr("gen_ai.operation.name", "execute_tool"), _attr("gen_ai.tool.name", e["name"])]
        span = {"traceId": trace_id, "spanId": _id(f"{run_id}:{e['call']}", 8),
                "parentSpanId": _id(f"{run_id}:{e['parent']}", 8) if e.get("parent") else root_id,
                "name": f"{'chat' if e['kind'] == 'llm' else 'execute_tool'} {e['name']}", "kind": 3 if e["kind"] == "llm" else 1,
                "startTimeUnixNano": str(int(s["t"] * 1e9)), "endTimeUnixNano": str(int(e["t"] * 1e9)), "attributes": attrs,
                "events": [{"name": f"blackbox.alert.{a['kind']}", "timeUnixNano": str(int(a["t"] * 1e9)),
                            "attributes": [_attr("severity", a["severity"]), _attr("detail", a["detail"])]} for a in alerts.get(e["call"], [])]}
        if e.get("error"):
            span["status"] = {"code": 2, "message": e["error"]}
        spans.append(span)
    return {"resourceSpans": [{"resource": {"attributes": [_attr("service.name", "blackbox")]},
                               "scopeSpans": [{"scope": {"name": "blackbox", "version": "0.2.0"}, "spans": spans}]}]}
