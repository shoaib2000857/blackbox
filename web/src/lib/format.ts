import { formatDistanceToNowStrict, format } from "date-fns"

export const ms = (v?: number | null) =>
  v == null ? "—" : v < 1 ? `${v.toFixed(2)}ms` : v < 1000 ? `${v.toFixed(0)}ms` : `${(v / 1000).toFixed(2)}s`
export const ago = (t: number) => formatDistanceToNowStrict(new Date(t * 1000), { addSuffix: true })
export const stamp = (t: number) => format(new Date(t * 1000), "MMM d, HH:mm:ss")
export const pct = (v?: number | null) => (v == null ? "—" : `${Math.round(v * 100)}%`)
export const short = (h?: string | null, n = 12) => (h ? `${h.slice(0, n)}…` : "—")
export const num = (v?: number | null) => (v ?? 0).toLocaleString()

export const TAINT_CLASS = { clean: "bg-clean", derived: "bg-derived", untrusted: "bg-untrusted" } as const
export const TAINT_TEXT = { clean: "text-clean", derived: "text-derived", untrusted: "text-untrusted" } as const
export const KIND_CLASS = {
  llm: "bg-llm/15 text-llm ring-llm/30",
  tool: "bg-tool/15 text-tool ring-tool/30",
  sink: "bg-sink/15 text-sink ring-sink/30",
} as const
export const SEV_CLASS = {
  critical: "bg-critical/15 text-critical ring-critical/30",
  high: "bg-high/15 text-high ring-high/30",
  medium: "bg-medium/15 text-medium ring-medium/30",
} as const
