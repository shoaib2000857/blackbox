import { useMemo, useState } from "react"
import { NavLink, useNavigate, useParams } from "react-router-dom"
import { Activity, FlaskConical, Search, ShieldCheck, Command as CommandIcon } from "lucide-react"
import { Input } from "@/components/ui/input"
import { Button } from "@/components/ui/button"
import { ScrollArea } from "@/components/ui/scroll-area"
import { Skeleton } from "@/components/ui/skeleton"
import { useRuns, useStats } from "@/lib/hooks"
import type { RunRow } from "@/lib/api"
import { ago, num } from "@/lib/format"
import { cn } from "@/lib/utils"
import { Logo, RecDot, SevTag, StatusTag } from "./tags"

const FILTERS = ["all", "flagged", "blocked", "replay"] as const
type Filter = (typeof FILTERS)[number]

const keep = (f: Filter) => (r: RunRow) =>
  f === "all" || (f === "flagged" && r.alerts > 0) || (f === "blocked" && r.blocked > 0) || (f === "replay" && r.mode === "replay")

export function Sidebar({ onPalette }: { onPalette: () => void }) {
  const [q, setQ] = useState("")
  const [filter, setFilter] = useState<Filter>("all")
  const runs = useRuns(q)
  const stats = useStats()
  const { id } = useParams()
  const nav = useNavigate()
  const rows = useMemo(() => (runs.data ?? []).filter(keep(filter)), [runs.data, filter])

  return (
    <aside className="flex h-full min-h-0 flex-col bg-sidebar/80 backdrop-blur">
      <div className="flex items-center gap-3 px-4 pt-4 pb-3">
        <Logo />
        <div className="leading-tight">
          <div className="font-mono text-[15px] font-semibold tracking-tight">blackbox</div>
          <div className="font-mono text-[10.5px] text-muted-foreground">agent flight recorder</div>
        </div>
        <Button variant="ghost" size="sm" className="ml-auto gap-1 font-mono text-[11px] text-muted-foreground" onClick={onPalette}>
          <CommandIcon className="size-3" />K
        </Button>
      </div>

      <nav className="grid grid-cols-2 gap-1 px-3">
        {[
          { to: id ? `/runs/${id}` : "/", icon: Activity, label: "Runs", end: false },
          { to: "/bench", icon: FlaskConical, label: "Benchmarks", end: true },
        ].map(({ to, icon: Icon, label }) => (
          <NavLink key={label} to={to}
            className={({ isActive }) => cn("flex items-center justify-center gap-1.5 rounded-md py-1.5 text-xs text-muted-foreground transition hover:text-foreground",
              isActive && (label === "Runs" ? "bg-accent text-foreground" : "bg-accent text-foreground"))}>
            <Icon className="size-3.5" />{label}
          </NavLink>
        ))}
      </nav>

      <div className="grid grid-cols-3 gap-1.5 px-3 pt-3">
        {([["runs", stats.data?.runs], ["flagged", stats.data?.flagged], ["blocked", stats.data?.blocked]] as const).map(([k, v]) => (
          <div key={k} className="rounded-md border bg-card/60 px-2.5 py-2">
            <div className={cn("font-mono text-lg font-semibold tabular-nums", k === "flagged" && v ? "text-critical" : k === "blocked" && v ? "text-ok" : "")}>
              {v == null ? <Skeleton className="h-6 w-8" /> : num(v)}
            </div>
            <div className="font-mono text-[9.5px] tracking-widest text-muted-foreground uppercase">{k}</div>
          </div>
        ))}
      </div>

      <div className="relative px-3 pt-3">
        <Search className="pointer-events-none absolute top-1/2 left-5.5 mt-1.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
        <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search runs, tags…" className="h-8 pl-7 font-mono text-xs" />
      </div>

      <div className="flex gap-1 px-3 pt-2.5">
        {FILTERS.map((f) => (
          <button key={f} onClick={() => setFilter(f)}
            className={cn("rounded-full border px-2.5 py-0.5 font-mono text-[10.5px] text-muted-foreground transition hover:text-foreground",
              filter === f && "border-primary/50 bg-primary/10 text-primary")}>{f}</button>
        ))}
      </div>
      <div className="px-4 pt-2 pb-1 font-mono text-[10px] text-muted-foreground/70">click to open · shift-click to diff</div>

      <ScrollArea className="min-h-0 flex-1 px-2 pb-3">
        {runs.isLoading && Array.from({ length: 6 }).map((_, i) => <Skeleton key={i} className="mx-1 my-1.5 h-12" />)}
        {rows.map((r) => {
          const color = r.status === "running" ? "bg-rec" : r.max_severity === "critical" ? "bg-critical" : r.max_severity === "high" || r.status === "error" ? "bg-high" : "bg-ok"
          return (
            <button key={r.run_id}
              onClick={(e) => (e.shiftKey && id && id !== r.run_id ? nav(`/runs/${id}?tab=diff&b=${r.run_id}`) : nav(`/runs/${r.run_id}`))}
              className={cn("group grid w-full grid-cols-[10px_1fr_auto] items-start gap-2.5 rounded-md px-2.5 py-2 text-left transition hover:bg-accent/60",
                r.run_id === id && "bg-accent ring-1 ring-border")}>
              {r.status === "running" ? <RecDot className="mt-1.5" /> : <span className={cn("mt-1.5 size-2 rounded-full", color)} />}
              <div className="min-w-0">
                <div className="truncate text-[12.5px] font-medium">{r.name}</div>
                <div className="truncate font-mono text-[10.5px] text-muted-foreground">
                  {r.mode}{r.mode === "replay" && " ⟲"} · {r.calls} calls · {ago(r.started)}
                </div>
              </div>
              <div className="flex flex-col items-end gap-1">
                {r.max_severity && <SevTag sev={r.max_severity} />}
                {r.blocked > 0 && <StatusTag><ShieldCheck className="mr-0.5 size-2.5" />{r.blocked}</StatusTag>}
              </div>
            </button>
          )
        })}
        {runs.data && !rows.length && <div className="px-3 py-8 text-center font-mono text-xs text-muted-foreground">no runs</div>}
      </ScrollArea>
    </aside>
  )
}
