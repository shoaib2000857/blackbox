import { AlertTriangle, ShieldCheck, ShieldAlert, RotateCcw } from "lucide-react"
import { motion } from "motion/react"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { enter, useArrivals } from "@/lib/motion"
import { denied, spanKind, type BBEvent, type RunModel } from "@/lib/api"
import { ms } from "@/lib/format"
import { cn } from "@/lib/utils"
import { KindTag, SevTag, TaintDot } from "../tags"

const BAR = { llm: "bg-llm", tool: "bg-tool", sink: "bg-sink" } as const
const MARK = { critical: "bg-critical shadow-critical", high: "bg-high shadow-high", medium: "bg-medium shadow-medium" } as const

export function Findings({ m, onPick }: { m: RunModel; onPick: (call: number) => void }) {
  const items = [
    ...m.alerts.map((a) => ({ e: a, k: "alert" as const })),
    ...m.policies.filter((p) => p.action !== "allow").map((p) => ({ e: p, k: "policy" as const })),
  ].sort((a, b) => a.e.seq - b.e.seq)
  const fresh = useArrivals(items.map((i) => i.e.seq))
  if (!items.length) return null
  return (
    <div className="grid gap-2 px-6 pt-4">
      {items.map(({ e, k }) => <Finding key={e.seq} e={e} k={k} onPick={onPick} fresh={fresh(e.seq)} />)}
    </div>
  )
}

function Finding({ e, k, onPick, fresh }: { e: BBEvent; k: "alert" | "policy"; onPick: (c: number) => void; fresh: boolean }) {
  const isAlert = k === "alert"
  const Icon = isAlert ? (e.severity === "medium" ? AlertTriangle : ShieldAlert) : ShieldCheck
  const tone = isAlert ? { critical: "text-critical bg-critical/12", high: "text-high bg-high/12", medium: "text-medium bg-medium/12" }[e.severity as "critical"] : "text-ok bg-ok/12"
  return (
    <motion.button {...(fresh ? enter : {})} onClick={() => onPick(e.call)}
      className={cn("grid grid-cols-[auto_1fr_auto] items-center gap-3 rounded-md border bg-card px-3 py-2.5 text-left transition hover:bg-accent/50",
        isAlert && e.severity === "critical" && "border-critical/25", !isAlert && "border-ok/25")}>
      <span className={cn("grid size-7 place-items-center rounded-md", tone)}><Icon className="size-4" /></span>
      <div className="min-w-0">
        <div className="truncate text-[13px]">
          {isAlert ? e.detail : <>Policy <b className="font-semibold">{e.rule}</b> → {e.action}{e.proposed ? ` (proposed ${e.proposed})` : ""}</>}
        </div>
        <div className="truncate font-mono text-[10.5px] text-muted-foreground">{isAlert ? e.kind : e.reason} · call #{e.call}</div>
      </div>
      {isAlert ? <SevTag sev={e.severity} /> : <span className="font-mono text-[10.5px] text-ok">{e.action}</span>}
    </motion.button>
  )
}

export function Timeline({ m, selected, onPick }: { m: RunModel; selected?: number; onPick: (call: number) => void }) {
  const fresh = useArrivals(m.spans.map((s) => s.call))
  if (!m.spans.length) return <div className="grid h-60 place-items-center font-mono text-xs text-muted-foreground">waiting for the first call…</div>
  const t0 = m.start?.t ?? m.spans[0].t0
  const now = Date.now() / 1000
  const tEnd = Math.max(...m.spans.map((s) => s.t1 ?? now), t0 + 1e-3)
  const x = (t: number) => ((t - t0) / (tEnd - t0)) * 100
  const blocked = denied(m)
  const alertsBy = new Map<number, BBEvent[]>()
  m.alerts.forEach((a) => alertsBy.set(a.call, [...(alertsBy.get(a.call) ?? []), a]))

  return (
    <div className="px-6 pt-4 pb-10">
      <div className="grid grid-cols-[minmax(240px,34%)_1fr_72px] gap-3 px-2 pb-2 text-xs text-muted-foreground">
        <span>Span</span><span>Waterfall <span className="font-mono tabular-nums">{ms((tEnd - t0) * 1000)}</span></span><span className="text-right">Latency</span>
      </div>
      {m.spans.map((s) => {
        const kind = spanKind(s)
        const a = x(s.t0), b = s.t1 != null ? x(s.t1) : 100
        const isBlocked = blocked.has(s.call)
        return (
          <motion.div key={s.call} {...(fresh(s.call) ? enter : {})} onClick={() => onPick(s.call)}
            className={cn("grid cursor-pointer grid-cols-[minmax(240px,34%)_1fr_72px] items-center gap-3 rounded-md px-2 py-1.5 transition hover:bg-accent/50",
              selected === s.call && "bg-accent ring-1 ring-border")}>
            <div className="flex min-w-0 items-center gap-2 font-mono text-[12.5px]" style={{ paddingLeft: s.depth * 16 }}>
              <span className="w-5 text-right text-[10px] text-muted-foreground">{s.call}</span>
              <KindTag kind={kind} />
              <span className="truncate">{s.name}</span>
              <TaintDot taint={s.taint} title={`input ${s.taint}`} />
              {s.taintOut && s.taintOut !== s.taint && <TaintDot taint={s.taintOut} title={`output ${s.taintOut}`} className="ring-1 ring-background" />}
              {isBlocked && <span className="rounded bg-ok/12 px-1 text-[10px] text-ok">blocked</span>}
              {s.replayed && <RotateCcw className="size-3 text-muted-foreground" />}
              {s.error && !isBlocked && <span className="rounded bg-critical/12 px-1 text-[10px] text-critical">error</span>}
            </div>
            <div className="relative h-4 rounded-sm bg-[repeating-linear-gradient(90deg,transparent_0_calc(10%-1px),oklch(1_0_0/4%)_calc(10%-1px)_10%)]">
              <Tooltip>
                <TooltipTrigger render={<div />}
                  className={cn("absolute top-[3px] h-2.5 min-w-[3px] rounded-[3px] transition-[left,width,opacity] duration-300 ease-out motion-reduce:transition-none", BAR[kind], s.t1 == null ? "rec-pulse opacity-50" : "opacity-85 hover:opacity-100")}
                  style={{ left: `${a}%`, width: `${Math.max(0.5, b - a)}%` }} />
                <TooltipContent className="font-mono text-[11px]">
                  #{s.call} {s.name} · {s.replayed ? "replayed" : ms(s.latency)} · in:{s.taint}{s.taintOut ? ` out:${s.taintOut}` : ""}
                </TooltipContent>
              </Tooltip>
              {(alertsBy.get(s.call) ?? []).map((al) => (
                <span key={al.seq} className={cn("absolute -top-0.5 h-5 w-[3px] rounded-full shadow-[0_0_8px]", MARK[al.severity as "critical"])} style={{ left: `${a}%` }} />
              ))}
            </div>
            <div className="text-right font-mono text-[11px] text-muted-foreground tabular-nums">{s.t1 == null ? "…" : s.replayed ? "replay" : ms(s.latency)}</div>
          </motion.div>
        )
      })}
    </div>
  )
}
