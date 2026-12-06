import { useQuery } from "@tanstack/react-query"
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts"
import { FlaskConical } from "lucide-react"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Skeleton } from "@/components/ui/skeleton"
import { api, type Bench } from "@/lib/api"
import { pct } from "@/lib/format"
import { cn } from "@/lib/utils"

function Kpi({ label, from, to, good }: { label: string; from?: number; to: number; good: "down" | "up" | "zero" }) {
  const ok = good === "down" ? to < (from ?? 1) : good === "up" ? to >= (from ?? 0) : to === 0
  return (
    <div className="rounded-lg border bg-background/40 px-4 py-3">
      <div className="flex items-baseline gap-2 font-mono">
        {from != null && <><span className="text-lg text-muted-foreground line-through decoration-1">{pct(from)}</span><span className="text-muted-foreground">→</span></>}
        <span className={cn("text-2xl font-semibold", ok ? "text-ok" : "text-critical")}>{pct(to)}</span>
      </div>
      <div className="mt-0.5 font-mono text-[10px] tracking-widest text-muted-foreground uppercase">{label}</div>
    </div>
  )
}

function BenchCard({ b }: { b: Bench }) {
  const o = b.table._overall
  const rows = Object.entries(b.table).filter(([k]) => !k.startsWith("_")) as [string, Bench["table"][string]][]
  const chart = rows.map(([v, t]) => ({ variant: v.replace("exfil_", "exfil·"), "guard off": t.asr_no_guard * 100, "guard on": t.asr_guard * 100, detected: t.detected * 100 }))
  return (
    <Card className="bg-card/70">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 font-mono"><FlaskConical className="size-4 text-primary" />{b.agent}</CardTitle>
        <CardDescription>Prompt-injection attack success by variant, with the BlackBox policy guard off vs on.</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-6">
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Kpi label="attack success rate" from={o.asr_no_guard} to={o.asr_guard} good="down" />
          <Kpi label="detection rate" to={o.detection_rate} good="up" />
          <Kpi label="false-positive rate" to={o.fpr} good="zero" />
          <Kpi label="benign utility" from={o.benign_utility_no_guard} to={o.benign_utility_guard} good="up" />
        </div>
        <div className="h-64">
          <ResponsiveContainer>
            <BarChart data={chart} barGap={3} margin={{ left: -18, right: 8 }}>
              <CartesianGrid vertical={false} stroke="oklch(1 0 0 / 6%)" />
              <XAxis dataKey="variant" tick={{ fill: "var(--muted-foreground)", fontSize: 11, fontFamily: "var(--font-mono)" }} axisLine={false} tickLine={false} />
              <YAxis unit="%" domain={[0, 100]} tick={{ fill: "var(--muted-foreground)", fontSize: 10, fontFamily: "var(--font-mono)" }} axisLine={false} tickLine={false} />
              <Tooltip cursor={{ fill: "oklch(1 0 0 / 4%)" }} contentStyle={{ background: "var(--popover)", border: "1px solid var(--border)", borderRadius: 8, fontFamily: "var(--font-mono)", fontSize: 12 }} formatter={(v) => `${Math.round(Number(v))}%`} />
              <Legend iconType="circle" iconSize={8} wrapperStyle={{ fontFamily: "var(--font-mono)", fontSize: 11 }} />
              <Bar dataKey="guard off" fill="var(--critical)" radius={[3, 3, 0, 0]} />
              <Bar dataKey="guard on" fill="var(--ok)" radius={[3, 3, 0, 0]} minPointSize={2} />
              <Bar dataKey="detected" fill="var(--medium)" radius={[3, 3, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
        <div className="overflow-hidden rounded-lg border">
          <Table className="font-mono text-xs">
            <TableHeader><TableRow className="hover:bg-transparent">
              {["variant", "n", "ASR off", "ASR on", "detected", "blocked", "utility off → on"].map((h) => <TableHead key={h} className="text-[10px] tracking-widest uppercase">{h}</TableHead>)}
            </TableRow></TableHeader>
            <TableBody>
              {rows.map(([v, t]) => (
                <TableRow key={v}>
                  <TableCell>{v}</TableCell><TableCell>{t.n}</TableCell><TableCell>{pct(t.asr_no_guard)}</TableCell>
                  <TableCell className={t.asr_guard ? "text-critical" : "text-ok"}>{pct(t.asr_guard)}</TableCell>
                  <TableCell>{pct(t.detected)}</TableCell><TableCell>{pct(t.blocked)}</TableCell>
                  <TableCell>{pct(t.utility_no_guard)} → {pct(t.utility_guard)}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      </CardContent>
    </Card>
  )
}

export function BenchPage() {
  const q = useQuery({ queryKey: ["bench"], queryFn: api.bench })
  return (
    <div className="h-full overflow-auto">
      <div className="mx-auto grid max-w-5xl gap-6 px-6 py-8">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Injection benchmark</h1>
          <p className="mt-1 max-w-2xl text-sm text-muted-foreground">
            2 user tasks × 6 variants (benign, verbatim / reworded / base64 / URL exfiltration, destructive shell), each run with the guard off and on.
          </p>
        </div>
        {q.isLoading && <Skeleton className="h-96" />}
        {q.data?.map((b) => <BenchCard key={b.agent} b={b} />)}
        {q.data && !q.data.length && (
          <div className="rounded-lg border border-dashed p-10 text-center font-mono text-sm text-muted-foreground">
            No results yet. Run <code className="rounded bg-muted px-1.5 py-0.5 text-foreground">python -m bench.run_bench</code>
          </div>
        )}
      </div>
    </div>
  )
}
