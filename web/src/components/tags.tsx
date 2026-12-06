import { cn } from "@/lib/utils"
import { KIND_CLASS, SEV_CLASS, TAINT_CLASS } from "@/lib/format"
import type { Severity, Taint } from "@/lib/api"

const base = "inline-flex items-center rounded px-1.5 py-px font-mono text-[10.5px] ring-1 ring-inset"

export function KindTag({ kind, className }: { kind: "llm" | "tool" | "sink"; className?: string }) {
  return <span className={cn(base, KIND_CLASS[kind], className)}>{kind}</span>
}

export function SevTag({ sev, className }: { sev: Severity; className?: string }) {
  return <span className={cn(base, SEV_CLASS[sev], className)}>{sev}</span>
}

export function StatusTag({ children, tone = "ok", className }: { children: React.ReactNode; tone?: "ok" | "rec" | "muted"; className?: string }) {
  const t = { ok: "bg-ok/12 text-ok ring-ok/30", rec: "bg-rec/12 text-rec ring-rec/30", muted: "bg-muted text-muted-foreground ring-border" }[tone]
  return <span className={cn(base, t, className)}>{children}</span>
}

export function TaintDot({ taint, title, className }: { taint: Taint; title?: string; className?: string }) {
  return <span title={title ?? taint} className={cn("inline-block size-2 shrink-0 rounded-[2px]", TAINT_CLASS[taint], className)} />
}

export function RecDot({ className }: { className?: string }) {
  return <span className={cn("inline-block size-2 rounded-full bg-rec rec-pulse", className)} />
}

export function Logo() {
  return (
    <div className="relative grid size-8 place-items-center rounded-lg bg-rec">
      <span className="h-1 w-4 rounded-full bg-white/90" />
    </div>
  )
}
