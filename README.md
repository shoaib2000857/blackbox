# BlackBox

**A flight recorder for LLM agents.** It records every model and tool call into a tamper-evident, hash-chained log. You can replay any run bit-exactly without calling a single API, ask "what if this tool had returned something else?", diff two runs to find the exact call where behaviour forked, and catch prompt-injected data flowing into dangerous actions.

> Status: **MVP code, not yet run**. `python examples/inbox_agent.py` runs the full story with no API key.

## The problem
Agents fail in ways you can't reproduce. The model is sampled, tools hit live systems, and by the time you notice that an agent emailed something it shouldn't have, the context that caused it is gone. Logging tools show you *what* happened. BlackBox lets you **re-execute** it, **change** it and **prove** it wasn't altered.

## Features
| | |
|---|---|
| **Record** | `@traced("llm" \| "tool")` decorators; nested spans via `contextvars`; content-addressed blob store (dedup) |
| **Tamper evidence** | Each event commits to the previous one: `hash = sha256(prev ‖ canonical_json(event))`. `verify()` names the first altered event. Optional Ed25519 signature of the head |
| **Deterministic replay** | Recorded outputs are served back in call order and validated against the input hash. Zero side effects, zero API cost |
| **Partial replay** | `live=("llm",)` re-runs the model (new prompt or new model) against *recorded* tools, giving a regression harness for prompt changes |
| **Counterfactual replay** | `overrides={k: value}` swaps one call's output and lets the rest of the run play out live |
| **Divergence detection** | A replay whose inputs stop matching the log emits a `divergence` event at the exact call (or raises, in strict mode) |
| **Run diff** | LCS alignment on `(kind, name, input_hash)`. It separates *control-flow forks* from *same-input/different-output* nondeterminism |
| **Taint tracking** | Outputs of `untrusted=True` tools are fragment-indexed. Text that reaches a `sink=True` tool verbatim is flagged **critical**, and text that passed through an LLM whose context was tainted is flagged **high**. Instruction-like text in untrusted data is flagged as possible prompt injection |
| **Viewer** | Run list, span tree with latency bars, alerts, input/output/hash inspector, side-by-side diff |

## Quickstart
```bash
pip install -e ".[ui,dev]"
pytest -q
python examples/inbox_agent.py      # record → replay → counterfactual → diff → verify
uvicorn server:app --port 8001      # http://localhost:8001
```
Record a real model by swapping `mock_llm` for `blackbox.adapters.anthropic_chat` / `openai_chat`.

## Architecture
```
agent code ──@traced──► Run (contextvar) ──► Store
                 │            │                ├─ runs/<id>.jsonl   hash-chained events
                 │            │                └─ blobs/<sha256>    payloads, dedup
                 │            ├─ replay cursor (recorded span_end by call index; input-hash check)
                 │            ├─ overrides (counterfactuals)
                 │            └─ taint engine (untrusted fragments → LLM-derived fragments → sinks)
                 ▼
             diff_runs (LCS alignment) ──► viewer (FastAPI + single-file UI)
```

## Roadmap
**Phase 1, MVP (this repo)**
- [x] Recorder, store, replay, counterfactuals, diff, taint, viewer, demo, tests
- [ ] Run against a real Claude / GPT tool-use agent and record example traces

**Phase 2, depth**
- [ ] Async support (`asyncio` tasks) and parallel tool calls, with replay keyed by causal position rather than global order
- [ ] OpenTelemetry GenAI semantic-conventions export and import
- [ ] Merkle tree over events, plus an RFC 3161 / transparency-log anchor, for third-party-verifiable audit
- [ ] Semantic taint: embedding similarity instead of verbatim fragments, so paraphrased exfiltration is caught (with measured precision and recall)
- [ ] **Delta debugging over counterfactuals**: automatically find the minimal set of tool outputs that flips a failure into a success

**Phase 3, research**
- [ ] Benchmark on AgentDojo / InjecAgent: detection rate of the taint engine vs. classifier-based injection detectors, and attack success rate with a policy gate on sinks
- [ ] Nondeterminism study: how often do production-style agents fork under identical inputs, and at which call types?

## Resume bullets (draft; fill in the X's after running the benchmarks)
- Built **BlackBox**, a flight recorder for LLM agents with a **hash-chained, tamper-evident event log**, **deterministic and counterfactual replay** (zero-API-cost re-execution), and an LCS-based run differ that separates control-flow forks from sampling nondeterminism.
- Designed an **information-flow (taint) engine** that tracks untrusted tool output through LLM context into side-effecting tools, flagging prompt-injection exfiltration paths. Evaluated on X AgentDojo scenarios with X% detection at X% false positives.
