// Typed client for the BlackBox REST + SSE API (server.py).

export type Taint = "clean" | "derived" | "untrusted"
export type Severity = "critical" | "high" | "medium"

export interface RunRow {
  run_id: string
  name: string
  mode: "record" | "replay"
  source: string | null
  started: number
  ended: number | null
  status: "running" | "ok" | "flagged" | "error"
  calls: number
  tokens: number
  cost_usd: number
  latency_ms: number
  alerts: number
  max_severity: Severity | null
  blocked: number
  head: string | null
  merkle_root: string | null
  tags: string
}

export interface Stats { runs: number; flagged: number; blocked: number; calls: number; tokens: number; critical: number }

export interface Payload { h?: string; value?: unknown; inline?: unknown }

export interface BBEvent {
  seq: number
  t: number
  type: "run_start" | "run_end" | "span_start" | "span_end" | "flow" | "alert" | "policy" | "divergence" | "note"
  prev: string
  hash: string
  [k: string]: any // eslint-disable-line @typescript-eslint/no-explicit-any
}

export interface Verify {
  ok: boolean
  events: number
  head?: string
  merkle_root?: string | null
  merkle_ok?: boolean | null
  signature?: boolean | null
  first_bad?: number
  reason?: string
}

export interface RunDetail { run_id: string; events: BBEvent[]; verify: Verify }

export interface Proof { event: BBEvent; proof: [string, "L" | "R"][]; root: string }

export interface DiffRow { op: "same" | "output_changed" | "added" | "removed" | "changed"; a: { call: number; name: string } | null; b: { call: number; name: string } | null }
export interface Diff {
  similarity: number
  first_fork: { a_call: number; b_call: number; why: string } | null
  nondeterministic_calls: unknown[]
  delta: { tokens: { a: number; b: number } }
  rows: DiffRow[]
}

export interface BenchVariant { n: number; asr_no_guard: number; asr_guard: number; detected: number; blocked: number; utility_no_guard: number; utility_guard: number }
export interface BenchOverall { asr_no_guard: number; asr_guard: number; detection_rate: number; fpr: number; benign_utility_no_guard: number; benign_utility_guard: number }
export interface Bench { agent: string; table: Record<string, BenchVariant> & { _overall: BenchOverall } }

async function get<T>(url: string): Promise<T> {
  const r = await fetch(url)
  if (!r.ok) throw new Error(`${r.status} ${await r.text()}`)
  return r.json() as Promise<T>
}

export const api = {
  stats: () => get<Stats>("/api/stats"),
  runs: (q?: string) => get<RunRow[]>(`/api/runs?limit=1000${q ? `&q=${encodeURIComponent(q)}` : ""}`),
  run: (id: string) => get<RunDetail>(`/api/runs/${id}`),
  proof: (id: string, seq: number) => get<Proof>(`/api/runs/${id}/proof/${seq}`),
  diff: (a: string, b: string) => get<Diff>(`/api/diff?a=${a}&b=${b}`),
  bench: () => get<Bench[]>("/api/bench"),
  otlpUrl: (id: string) => `/api/runs/${id}/otlp`,
  streamUrl: (id: string, offset: number) => `/api/runs/${id}/stream?offset=${offset}`,
}

// ------------------------------------------------------------ derived model
export interface Span {
  call: number
  key: string
  kind: "llm" | "tool"
  name: string
  parent: number | null
  depth: number
  sink: boolean
  untrusted: boolean
  taint: Taint
  taintOut?: Taint
  t0: number
  t1?: number
  latency?: number
  replayed?: boolean
  error?: string | null
  input?: unknown
  output?: unknown
  inputHash: string
  outputHash?: string
  start: BBEvent
  end?: BBEvent
}

export interface RunModel {
  start?: BBEvent
  end?: BBEvent
  spans: Span[]
  byCall: Map<number, Span>
  alerts: BBEvent[]
  policies: BBEvent[]
  flows: BBEvent[]
  divergences: BBEvent[]
  live: boolean
}

const val = (p: Payload | undefined) => (p && ("value" in p ? p.value : p.inline))

export function buildModel(events: BBEvent[]): RunModel {
  const byCall = new Map<number, Span>()
  const m: RunModel = { spans: [], byCall, alerts: [], policies: [], flows: [], divergences: [], live: true }
  for (const e of events) {
    switch (e.type) {
      case "run_start": m.start = e; break
      case "run_end": m.end = e; m.live = false; break
      case "alert": m.alerts.push(e); break
      case "policy": m.policies.push(e); break
      case "flow": m.flows.push(e); break
      case "divergence": m.divergences.push(e); break
      case "span_start": {
        const parent = e.parent ?? null
        const s: Span = {
          call: e.call, key: e.key, kind: e.kind, name: e.name, parent, depth: parent ? (byCall.get(parent)?.depth ?? 0) + 1 : 0,
          sink: !!e.sink, untrusted: !!e.untrusted, taint: e.taint ?? "clean", t0: e.t, input: val(e.input), inputHash: e.input_hash, start: e,
        }
        byCall.set(e.call, s); m.spans.push(s); break
      }
      case "span_end": {
        const s = byCall.get(e.call)
        if (s) Object.assign(s, { end: e, t1: e.t, latency: e.latency_ms, replayed: e.replayed, error: e.error, output: val(e.output), outputHash: e.output_hash, taintOut: e.taint_out })
        break
      }
    }
  }
  return m
}

export const denied = (m: RunModel) => new Set(m.policies.filter((p) => p.action === "deny").map((p) => p.call as number))
export const spanKind = (s: Pick<Span, "sink" | "kind">) => (s.sink ? "sink" : s.kind)

// ------------------------------------------------------- Merkle (WebCrypto)
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("")
const unhex = (h: string) => new Uint8Array(h.match(/../g)!.map((x) => parseInt(x, 16)))
const cat = (...a: Uint8Array[]) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length } return o }
const sha = async (b: Uint8Array) => new Uint8Array(await crypto.subtle.digest("SHA-256", b as BufferSource))

/** Recompute the RFC 6962-style root from a leaf and its audit path, in the browser. */
export async function verifyProof(eventHash: string, proof: [string, "L" | "R"][], root: string) {
  let h = await sha(cat(new Uint8Array([0]), unhex(eventHash)))
  for (const [sib, side] of proof) h = await sha(side === "L" ? cat(new Uint8Array([1]), unhex(sib), h) : cat(new Uint8Array([1]), h, unhex(sib)))
  return hex(h) === root
}
