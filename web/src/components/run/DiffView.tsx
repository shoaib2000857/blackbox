import { useQuery } from "@tanstack/react-query"
import { GitFork } from "lucide-react"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import { api } from "@/lib/api"
import { useRuns } from "@/lib/hooks"
import { pct } from "@/lib/format"
import { cn } from "@/lib/utils"

const OP = {
  same: "text-muted-foreground", output_changed: "text-high", added: "text-ok", removed: "text-critical", changed: "text-llm",
} as const

export function DiffView({ a, b, onB }: { a: string; b?: string; onB: (id: string) => void }) {
  const runs = useRuns("")
  const others = (runs.data ?? []).filter((r) => r.run_id !== a)
  const target = b ?? (others.find((r) => r.source === a) ?? others.find((r) => r.run_id === others[0]?.run_id))?.run_id
  const d = useQuery({ queryKey: ["diff", a, target], queryFn: () => api.diff(a, target!), enabled: !!target })

  return (
    <div className="px-6 pt-4 pb-10">
      <div className="flex flex-wrap items-center gap-3 font-mono text-xs text-muted-foreground">
        <GitFork className="size-4 text-primary" /> compare with
        <Select value={target ?? ""} onValueChange={(v) => v && onB(v as string)} items={others.map((r) => ({ value: r.run_id, label: `${r.name} · ${r.run_id}` }))}>
          <SelectTrigger className="h-8 w-[420px] font-mono text-xs"><SelectValue placeholder="pick a run" /></SelectTrigger>
          <SelectContent className="max-h-80">
            {others.map((r) => <SelectItem key={r.run_id} value={r.run_id} className="font-mono text-xs">{r.name} · {r.run_id}</SelectItem>)}
          </SelectContent>
        </Select>
      </div>

      {d.isLoading && <Skeleton className="mt-6 h-40" />}
      {d.data && (
        <>
          <div className="mt-5 grid grid-cols-2 gap-3 md:grid-cols-4">
            {[
              ["similarity", pct(d.data.similarity)],
              ["first fork", d.data.first_fork ? `A#${d.data.first_fork.a_call} / B#${d.data.first_fork.b_call}` : "none"],
              ["nondeterministic", String(d.data.nondeterministic_calls.length)],
              ["tokens", `${d.data.delta.tokens.a} → ${d.data.delta.tokens.b}`],
            ].map(([k, v]) => (
              <div key={k} className="rounded-lg border bg-card/60 px-3 py-2.5">
                <div className="font-mono text-lg font-semibold">{v}</div>
                <div className="font-mono text-[10px] tracking-widest text-muted-foreground uppercase">{k}</div>
              </div>
            ))}
          </div>
          {d.data.first_fork && <div className="mt-3 font-mono text-xs text-high">⑂ runs fork at call #{d.data.first_fork.a_call}: {d.data.first_fork.why}</div>}
          <div className="mt-4 overflow-hidden rounded-lg border bg-card/50 font-mono text-[12px]">
            <div className="grid grid-cols-[130px_1fr_1fr] gap-3 border-b px-4 py-2 text-[10px] tracking-widest text-muted-foreground uppercase">
              <span>op</span><span>A · {a}</span><span>B · {target}</span>
            </div>
            {d.data.rows.map((r, i) => (
              <div key={i} className={cn("grid grid-cols-[130px_1fr_1fr] gap-3 border-b border-border/50 px-4 py-1.5", r.op !== "same" && "bg-accent/30")}>
                <span className={OP[r.op]}>{r.op.replace("_", " ")}</span>
                <span className={!r.a ? "text-muted-foreground/50" : ""}>{r.a ? `#${r.a.call} ${r.a.name}` : "—"}</span>
                <span className={!r.b ? "text-muted-foreground/50" : ""}>{r.b ? `#${r.b.call} ${r.b.name}` : "—"}</span>
              </div>
            ))}
          </div>
        </>
      )}
      {!target && runs.data && <div className="mt-10 text-center font-mono text-xs text-muted-foreground">no other runs to compare</div>}
    </div>
  )
}
