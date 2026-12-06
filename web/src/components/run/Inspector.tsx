import { useQuery } from "@tanstack/react-query"
import { JsonView, collapseAllNested, darkStyles } from "react-json-view-lite"
import "react-json-view-lite/dist/index.css"
import { Copy, Fingerprint, ShieldCheck, ShieldX, X } from "lucide-react"
import { toast } from "sonner"
import { AnimatePresence, motion } from "motion/react"
import { Button } from "@/components/ui/button"
import { ScrollArea } from "@/components/ui/scroll-area"
import { Separator } from "@/components/ui/separator"
import { Skeleton } from "@/components/ui/skeleton"
import { api, spanKind, verifyProof, type RunModel, type BBEvent } from "@/lib/api"
import { ms, short, TAINT_TEXT } from "@/lib/format"
import { cn } from "@/lib/utils"
import { KindTag, SevTag } from "../tags"

export type Selection = { type: "span"; call: number } | { type: "event"; seq: number }

const jsonStyle = { ...darkStyles, container: "json-view-lite", label: "text-sky-300/90 mr-1", stringValue: "text-amber-200", numberValue: "text-rose-300", booleanValue: "text-violet-300", nullValue: "text-violet-300" }

function Json({ value }: { value: unknown }) {
  if (value === undefined) return <div className="font-mono text-xs text-muted-foreground">—</div>
  const data = value !== null && typeof value === "object" ? (value as object) : { value }
  return (
    <div className="max-h-[340px] overflow-auto rounded-md border bg-background/60 p-2.5">
      <JsonView data={data} shouldExpandNode={collapseAllNested} style={jsonStyle} />
    </div>
  )
}

function Section({ title, children, action }: { title: string; children: React.ReactNode; action?: React.ReactNode }) {
  return (
    <section className="px-4 py-3.5">
      <div className="mb-2 flex items-center justify-between text-xs font-medium text-muted-foreground">{title}{action}</div>
      {children}
    </section>
  )
}

const Hash = ({ label, h }: { label: string; h?: string }) => (
  <div className="flex items-center gap-2 font-mono text-[10.5px] text-muted-foreground"><span className="w-10 shrink-0">{label}</span><span className="truncate">{h ?? "—"}</span></div>
)

export function Inspector({ runId, m, events, sel, onSel, onClose }: {
  runId: string; m: RunModel; events: BBEvent[]; sel: Selection; onSel: (s: Selection) => void; onClose: () => void
}) {
  return (
    <div className="flex h-full min-h-0 flex-col border-l bg-sidebar">
      <ScrollArea className="min-h-0 flex-1">
        <AnimatePresence mode="wait" initial={false}>
          <motion.div key={sel.type === "span" ? `c${sel.call}` : `e${sel.seq}`}
            initial={{ opacity: 0, x: 6 }} animate={{ opacity: 1, x: 0 }} exit={{ opacity: 0 }} transition={{ duration: 0.14, ease: [0.2, 0, 0, 1] }}>
            {sel.type === "span" ? <SpanInspector runId={runId} m={m} call={sel.call} onSel={onSel} onClose={onClose} />
              : <EventInspector runId={runId} events={events} seq={sel.seq} live={m.live} onClose={onClose} />}
          </motion.div>
        </AnimatePresence>
      </ScrollArea>
    </div>
  )
}

function Header({ children, onClose, sub }: { children: React.ReactNode; onClose: () => void; sub?: string }) {
  return (
    <div className="sticky top-0 z-10 border-b bg-sidebar px-4 py-3.5">
      <div className="flex items-center gap-2 font-mono text-[14px] font-semibold">{children}
        <Button variant="ghost" size="icon" className="ml-auto size-7" onClick={onClose}><X className="size-4" /></Button>
      </div>
      {sub && <div className="mt-1 truncate font-mono text-[10.5px] text-muted-foreground">{sub}</div>}
    </div>
  )
}

function SpanInspector({ runId, m, call, onSel, onClose }: { runId: string; m: RunModel; call: number; onSel: (s: Selection) => void; onClose: () => void }) {
  const s = m.byCall.get(call)
  if (!s) return null
  const alerts = m.alerts.filter((a) => a.call === call)
  const pols = m.policies.filter((p) => p.call === call)
  const ins = m.flows.filter((f) => f.dst === call)
  const outs = m.flows.filter((f) => f.src === call)
  const snippet = `with Run("${m.start?.name}", mode="replay", source="${runId}",\n         live=("llm",), overrides={"${s.key}": ...}):\n    agent()   # what if this call returned something else?`

  return (
    <>
      <Header onClose={onClose} sub={s.key}><KindTag kind={spanKind(s)} />{s.name}</Header>
      {(alerts.length > 0 || pols.length > 0) && (
        <Section title="Findings">
          <div className="grid gap-2">
            {alerts.map((a) => <div key={a.seq} className="flex items-start gap-2 text-[12.5px]"><SevTag sev={a.severity} className="mt-0.5" />{a.detail}</div>)}
            {pols.map((p) => <div key={p.seq} className="flex items-start gap-2 text-[12.5px]"><span className="mt-0.5 font-mono text-[10.5px] text-ok">{p.action}</span>policy <b>{p.rule}</b>: {p.reason}</div>)}
          </div>
        </Section>
      )}
      <Separator />
      <Section title="Provenance">
        <div className="grid grid-cols-[88px_1fr] gap-x-3 gap-y-1.5 font-mono text-[12px]">
          <span className="text-muted-foreground">input</span><b className={TAINT_TEXT[s.taint]}>{s.taint}</b>
          <span className="text-muted-foreground">output</span><b className={s.taintOut ? TAINT_TEXT[s.taintOut] : ""}>{s.taintOut ?? "—"}</b>
          <span className="text-muted-foreground">flows in</span>
          <div className="flex flex-wrap gap-1.5">{ins.length ? ins.map((f, i) => <button key={i} onClick={() => onSel({ type: "span", call: f.src })} className={cn("hover:underline", TAINT_TEXT[f.label as "clean"])}>#{f.src}<span className="text-muted-foreground"> {f.how}</span></button>) : "—"}</div>
          <span className="text-muted-foreground">flows out</span>
          <div className="flex flex-wrap gap-1.5">{outs.length ? outs.map((f, i) => <button key={i} onClick={() => onSel({ type: "span", call: f.dst })} className="text-muted-foreground hover:text-foreground hover:underline">#{f.dst}</button>) : "—"}</div>
        </div>
      </Section>
      <Separator />
      <Section title="Input"><Json value={s.input} /><div className="mt-2"><Hash label="sha256" h={s.inputHash} /></div></Section>
      <Separator />
      <Section title={`Output${s.replayed ? " · replayed" : ""}${s.latency != null ? ` · ${ms(s.latency)}` : ""}`}>
        {s.error ? <pre className="rounded-md border border-critical/30 bg-critical/5 p-2.5 font-mono text-[11.5px] whitespace-pre-wrap text-critical">{s.error}</pre> : <Json value={s.output} />}
        <div className="mt-2"><Hash label="sha256" h={s.outputHash} /></div>
      </Section>
      <Separator />
      <Section title="Counterfactual replay" action={
        <Button variant="ghost" size="icon" className="size-6" onClick={() => { navigator.clipboard.writeText(snippet); toast.success("Replay snippet copied") }}><Copy className="size-3" /></Button>}>
        <pre className="overflow-x-auto rounded-md border bg-background/60 p-2.5 font-mono text-[11px] leading-relaxed text-muted-foreground">{snippet}</pre>
      </Section>
      <Separator />
      <Section title="Chain">
        <Hash label="prev" h={(s.end ?? s.start).prev} /><Hash label="hash" h={(s.end ?? s.start).hash} />
      </Section>
    </>
  )
}

function EventInspector({ runId, events, seq, live, onClose }: { runId: string; events: BBEvent[]; seq: number; live: boolean; onClose: () => void }) {
  const e = events.find((x) => x.seq === seq)
  const proof = useQuery({
    queryKey: ["proof", runId, seq], enabled: !live && !!e,
    queryFn: async () => { const p = await api.proof(runId, seq); return { ...p, valid: await verifyProof(e!.hash, p.proof, p.root) } },
  })
  if (!e) return null
  return (
    <>
      <Header onClose={onClose} sub={`seq ${seq} · ${e.hash}`}><Fingerprint className="size-4 text-muted-foreground" />event #{seq} · {e.type}</Header>
      <Section title="Merkle inclusion proof">
        {live ? <div className="font-mono text-xs text-muted-foreground">run still recording: no Merkle root yet</div>
          : proof.isLoading ? <Skeleton className="h-24" />
          : proof.data ? (
            <div className="grid gap-2.5">
              <div className={cn("flex items-center gap-2 rounded-md border px-3 py-2 font-mono text-xs", proof.data.valid ? "border-ok/30 bg-ok/8 text-ok" : "border-critical/30 bg-critical/8 text-critical")}>
                {proof.data.valid ? <ShieldCheck className="size-4" /> : <ShieldX className="size-4" />}
                {proof.data.valid ? "verified in your browser (WebCrypto)" : "proof invalid"}
              </div>
              <Hash label="root" h={proof.data.root} />
              <ol className="grid gap-1">
                {proof.data.proof.map(([h, side], i) => (
                  <li key={i} className="flex items-center gap-2 font-mono text-[10.5px] text-muted-foreground">
                    <span className="w-4 text-right">{i}</span><span className="rounded bg-muted px-1 text-[9px]">{side}</span><span className="truncate">{short(h, 40)}</span>
                  </li>
                ))}
              </ol>
              <p className="font-mono text-[11px] text-muted-foreground" title="These sibling hashes prove the event is part of the run without revealing any other event.">
                {proof.data.proof.length} sibling hashes · {events.length} events in run
              </p>
            </div>
          ) : <div className="font-mono text-xs text-critical">{String(proof.error)}</div>}
      </Section>
      <Separator />
      <Section title="Event"><Json value={e} /></Section>
    </>
  )
}
