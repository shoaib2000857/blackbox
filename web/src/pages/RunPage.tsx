import { lazy, Suspense, useMemo } from "react"
import { useParams, useSearchParams } from "react-router-dom"
import { Download, Link2, PenLine, ShieldCheck, ShieldX } from "lucide-react"
import { toast } from "sonner"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { api, buildModel } from "@/lib/api"
import { useRun } from "@/lib/hooks"
import { ms, num, short, stamp } from "@/lib/format"
import { RecDot, StatusTag } from "@/components/tags"
import { Findings, Timeline } from "@/components/run/Timeline"
import { EventLog } from "@/components/run/EventLog"
import { DiffView } from "@/components/run/DiffView"
import { Inspector, type Selection } from "@/components/run/Inspector"
const ProvenanceGraph = lazy(() => import("@/components/run/ProvenanceGraph").then((m) => ({ default: m.ProvenanceGraph })))

const TABS = [["timeline", "Timeline"], ["graph", "Provenance graph"], ["events", "Event log"], ["diff", "Diff"]] as const

export function RunPage() {
  const { id } = useParams<{ id: string }>()
  const [sp, setSp] = useSearchParams()
  const tab = sp.get("tab") ?? "timeline"
  const sel: Selection | null = sp.get("call") ? { type: "span", call: Number(sp.get("call")) } : sp.get("seq") ? { type: "event", seq: Number(sp.get("seq")) } : null
  const q = useRun(id)
  const m = useMemo(() => (q.data ? buildModel(q.data.events) : null), [q.data])

  const patch = (kv: Record<string, string | null>) => setSp((p) => {
    const n = new URLSearchParams(p)
    for (const [k, v] of Object.entries(kv)) (v == null ? n.delete(k) : n.set(k, v))
    return n
  }, { replace: true })
  const pick = (s: Selection | null) => patch(s?.type === "span" ? { call: String(s.call), seq: null } : s?.type === "event" ? { seq: String(s.seq), call: null } : { call: null, seq: null })

  if (q.isError) return <div className="grid h-full place-items-center font-mono text-sm text-critical">{String(q.error)}</div>
  if (!q.data || !m || !id) return <div className="space-y-3 p-6"><Skeleton className="h-8 w-80" /><Skeleton className="h-5 w-[32rem]" /><Skeleton className="mt-6 h-72" /></div>

  const v = q.data.verify
  const t = m.end?.totals ?? {}
  const rs = m.start ?? ({} as Record<string, never>)
  const blocked = m.end?.blocked ?? m.policies.filter((p) => p.action === "deny").length

  const main = (
    <div className="flex h-full min-h-0 flex-col">
      <header className="border-b bg-gradient-to-b from-card/60 to-transparent px-6 pt-5">
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-xl font-semibold tracking-tight">{rs.name}</h1>
          <StatusTag tone="muted">{rs.mode}{rs.source ? ` of ${short(rs.source, 15)}` : ""}</StatusTag>
          {m.live ? <StatusTag tone="rec"><RecDot className="mr-1.5 size-1.5" />recording</StatusTag>
            : v.ok ? (
              <Tooltip>
                <TooltipTrigger render={<span />}><StatusTag><ShieldCheck className="mr-1 size-3" />verified · {v.events} events{v.merkle_ok ? " · merkle ✓" : ""}</StatusTag></TooltipTrigger>
                <TooltipContent className="max-w-sm font-mono text-[10.5px] break-all">merkle root {v.merkle_root}<br />head {v.head}</TooltipContent>
              </Tooltip>
            ) : <StatusTag tone="rec"><ShieldX className="mr-1 size-3" />tampered at event {v.first_bad}: {v.reason}</StatusTag>}
          {v.signature === true && <StatusTag><PenLine className="mr-1 size-3" />signed</StatusTag>}
          {(rs.tags ?? []).map((tg: string) => <StatusTag key={tg} tone="muted">#{tg}</StatusTag>)}
          <div className="ml-auto flex gap-1">
            <Button variant="ghost" size="sm" className="gap-1.5 text-xs" onClick={() => { navigator.clipboard.writeText(location.href); toast.success("Link copied") }}><Link2 className="size-3.5" />Share</Button>
            <Button variant="ghost" size="sm" className="gap-1.5 text-xs" render={<a href={api.otlpUrl(id)} download={`${id}.otlp.json`} />}><Download className="size-3.5" />OTLP</Button>
          </div>
        </div>
        <div className="mt-3 flex flex-wrap gap-x-6 gap-y-1 font-mono text-[11.5px] text-muted-foreground">
          <span>run <b className="font-medium text-foreground">{id}</b></span>
          <span>started <b className="font-medium text-foreground">{rs.t ? stamp(rs.t) : "—"}</b></span>
          <span>calls <b className="font-medium text-foreground">{t.calls ?? m.spans.length}</b></span>
          <span>tokens <b className="font-medium text-foreground">{num(t.tokens)}</b></span>
          <span>latency <b className="font-medium text-foreground">{ms(t.latency_ms ?? 0)}</b></span>
          <span>alerts <b className={m.alerts.length ? "font-medium text-critical" : "font-medium text-foreground"}>{m.alerts.length}</b></span>
          <span>blocked <b className={blocked ? "font-medium text-ok" : "font-medium text-foreground"}>{blocked}</b></span>
          {rs.policy && <span>policy <b className="font-medium text-foreground">{rs.policy.length} rules</b></span>}
        </div>
        <Tabs value={tab} onValueChange={(val) => patch({ tab: String(val) })} className="mt-3">
          <TabsList variant="line" className="h-9 gap-4 p-0">
            {TABS.map(([k, label]) => <TabsTrigger key={k} value={k} className="px-0 text-[13px] data-active:after:bg-primary">{label}</TabsTrigger>)}
          </TabsList>
        </Tabs>
      </header>
      <div className="relative min-h-0 flex-1 overflow-auto">
        {tab === "timeline" && <><Findings m={m} onPick={(c) => pick({ type: "span", call: c })} /><Timeline m={m} selected={sel?.type === "span" ? sel.call : undefined} onPick={(c) => pick({ type: "span", call: c })} /></>}
        {tab === "graph" && <Suspense fallback={<Skeleton className="m-6 h-96" />}><ProvenanceGraph m={m} selected={sel?.type === "span" ? sel.call : undefined} onPick={(c) => pick({ type: "span", call: c })} /></Suspense>}
        {tab === "events" && <EventLog events={q.data.events} selected={sel?.type === "event" ? sel.seq : undefined} onPick={(s) => pick({ type: "event", seq: s })} />}
        {tab === "diff" && <DiffView a={id} b={sp.get("b") ?? undefined} onB={(b) => patch({ b })} />}
      </div>
    </div>
  )

  if (!sel) return main
  return (
    <ResizablePanelGroup orientation="horizontal">
      <ResizablePanel defaultSize="66" minSize="35">{main}</ResizablePanel>
      <ResizableHandle withHandle />
      <ResizablePanel defaultSize="34" minSize="22">
        <Inspector runId={id} m={m} events={q.data.events} sel={sel} onSel={pick} onClose={() => pick(null)} />
      </ResizablePanel>
    </ResizablePanelGroup>
  )
}
