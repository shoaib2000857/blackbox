# BlackBox architecture

## Components

| module | responsibility |
|---|---|
| `blackbox/recorder.py` | `Run` (context manager, sync and async), `@traced`, causal keys, replay lookup, alerts, policy enforcement |
| `blackbox/store.py` | append-only JSONL hash chain, content-addressed blobs, SQLite index, verification, proofs, signing |
| `blackbox/merkle.py` | RFC 6962-style Merkle tree (domain-separated leaf `0x00` / node `0x01`), proofs, verification |
| `blackbox/taint.py` | provenance: fragment and atom fingerprints, labels, flow edges, control-arg detection, markers |
| `blackbox/policy.py` | declarative rules → `Decision` (deny / warn / approve / allow); fail-closed approvals |
| `blackbox/proxy.py` | OpenAI / Anthropic gateway; `Gateway` core is transport-independent (unit-tested with a fake upstream) |
| `blackbox/minimize.py` | ddmin over counterfactual replays → minimal culprit tool outputs |
| `blackbox/diff.py` | LCS alignment of two runs on `(kind, name, input_hash)`; first fork, nondeterminism |
| `blackbox/otel.py` | OTLP JSON export using GenAI semantic conventions |
| `server.py` + `ui/` | REST + SSE API and a single-file console (no build step) |
| `bench/` | prompt-injection benchmark: world, scenarios, mock and real agents, metrics |

## Event model

Each run is `runs/<run_id>.jsonl`. Every line is an event with `seq`, `t`, `type`, `prev` and `hash`, where
`hash = sha256(prev ‖ canonical_json(event without hash))`. Types:

- `run_start` (name, mode, source, live, overrides, tags, policy) · `run_end` (status, totals, alerts, blocked, `merkle_root`, provenance graph)
- `span_start` (call, key, kind, name, parent, input ref, input_hash, taint, sink, untrusted, sources) · `span_end` (output ref, output_hash, latency, replayed, error, taint_out, tokens, cost)
- `flow` (src → dst, label, how) · `alert` (kind, severity, detail) · `policy` (action, rule, reason) · `divergence` (expected vs got)

Payloads > 512 bytes go to `blobs/<sha256>` and are referenced by hash, so the chain stays small and identical
outputs are deduplicated. `index.sqlite` is a cache and can be rebuilt from the logs (`blackbox reindex`).

## Integrity

1. **Chain**: detects modification, deletion and reordering, and reports the first bad event.
2. **Merkle root** in `run_end`: commits to every earlier event; enables O(log n) inclusion proofs so a single event
   (e.g. an alert handed to a security team) can be proven without disclosing the rest of the run.
3. **Signature** (optional): Ed25519 over `head:merkle_root`, stored in `runs/<id>.sig`.

## Replay

Each call gets a causal key `<parent_key>/<name>#<ordinal among siblings>`. Replay buckets recorded `span_end`s by
key without ordinal and prefers an exact key+input-hash match, then an input-hash match, which tolerates benign
reordering (e.g. `asyncio.gather`). Overrides (by key or call index) are checked first; kinds listed in `live`
execute for real. A miss emits a `divergence` event and, with `strict=True`, raises `DivergenceError`.

## Provenance and the control/payload split

Outputs of `untrusted=True` tools are indexed by 24-character fragments and by atoms (emails, URLs, identifiers ≥ 4
chars). Inputs of later calls are matched against the index to produce flow edges and a label
(`clean` < `derived` < `untrusted`). For sink calls, arguments in `CONTROL_ARGS` (`to`, `url`, `cmd`, …) are checked
separately: if untrusted content **chose** them, that is a hijack (critical); if untrusted content only **appears in the
payload**, that is usually legitimate (a summary) and is a medium-severity note. This split is what lets the guard
block reworded / encoded exfiltration (destination is still attacker-chosen) with no false positives on benign
summarization tasks.

## Policy enforcement

The policy runs inside `_begin`, before the sink executes. A deny is recorded as a `policy` event, the span is still
closed with a `PolicyViolation` error (so the chain shows exactly what was attempted), and the exception propagates to
the agent, which typically reports it to the model. In the gateway, denied tool calls are removed from the model
response and replaced by an explanatory note, so unmodified agents are protected too.

## Root-cause minimization

Given a failure predicate over a run (e.g. "a critical alert fired"), `minimize` replays the run with the model live and
untrusted tool outputs replaced by a neutral value, then applies Zeller's ddmin to find the minimal subset of original
outputs that still reproduces the failure. Every probe is itself a recorded, verifiable run.

## Trade-offs and limits

- Taint is heuristic (fingerprints, not information-flow inside the model); paraphrased payloads are caught by the
  control-arg check and secret detection, not by similarity.
- Replay of nondeterministic code outside traced calls (clocks, randomness) is the user's responsibility; divergences
  are surfaced rather than hidden.
- The gateway reconstructs tool spans from the conversation, so tool latency there is not measured.
