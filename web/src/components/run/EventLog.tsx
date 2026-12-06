import { useMemo, useState } from "react"
import { flexRender, getCoreRowModel, getFilteredRowModel, useReactTable, type ColumnDef } from "@tanstack/react-table"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import type { BBEvent } from "@/lib/api"
import { cn } from "@/lib/utils"

const TYPE_TONE: Record<string, string> = { alert: "text-critical", policy: "text-ok", divergence: "text-high", flow: "text-derived", run_start: "text-foreground", run_end: "text-foreground" }
const TYPES = ["all", "span_start", "span_end", "flow", "alert", "policy", "divergence"]

const summary = (e: BBEvent) =>
  [e.name ?? e.kind ?? e.status ?? e.rule ?? "", e.call ? `#${e.call}` : "", e.type === "flow" ? `#${e.src} → #${e.dst} (${e.label})` : "", e.detail ? `· ${e.detail}` : ""].filter(Boolean).join(" ")

export function EventLog({ events, selected, onPick }: { events: BBEvent[]; selected?: number; onPick: (seq: number) => void }) {
  const [type, setType] = useState("all")
  // memoised: a fresh array each render makes TanStack Table re-derive and re-render forever
  const columnFilters = useMemo(() => (type === "all" ? [] : [{ id: "type", value: type }]), [type])
  const columns = useMemo<ColumnDef<BBEvent>[]>(() => [
    { accessorKey: "seq", header: "#", size: 48, cell: (c) => <span className="text-muted-foreground">{c.getValue<number>()}</span> },
    { accessorKey: "type", header: "type", size: 110, filterFn: "equalsString", cell: (c) => <span className={TYPE_TONE[c.getValue<string>()] ?? "text-muted-foreground"}>{c.getValue<string>()}</span> },
    { id: "summary", header: "summary", accessorFn: summary, cell: (c) => <span className="block max-w-[520px] truncate">{c.getValue<string>()}</span> },
    { accessorKey: "hash", header: "hash", size: 150, cell: (c) => <span className="text-muted-foreground/70">{c.getValue<string>().slice(0, 16)}…</span> },
  ], [])
  const table = useReactTable({
    data: events, columns, getCoreRowModel: getCoreRowModel(), getFilteredRowModel: getFilteredRowModel(),
    state: { columnFilters }, autoResetPageIndex: false,
  })

  return (
    <div className="px-6 pt-4 pb-10">
      <div className="mb-3 flex flex-wrap gap-1">
        {TYPES.map((t) => (
          <button key={t} onClick={() => setType(t)}
            className={cn("rounded-full border px-2.5 py-0.5 font-mono text-[10.5px] text-muted-foreground hover:text-foreground", type === t && "bg-accent text-foreground ring-1 ring-border")}>
            {t}
          </button>
        ))}
      </div>
      <div className="overflow-hidden rounded-lg border bg-card/50">
        <Table className="font-mono text-[11.5px]">
          <TableHeader>
            {table.getHeaderGroups().map((hg) => (
              <TableRow key={hg.id} className="hover:bg-transparent">
                {hg.headers.map((h) => <TableHead key={h.id} style={{ width: h.getSize() }} className="h-8 font-sans text-xs font-normal text-muted-foreground">{flexRender(h.column.columnDef.header, h.getContext())}</TableHead>)}
              </TableRow>
            ))}
          </TableHeader>
          <TableBody>
            {table.getRowModel().rows.map((r) => (
              <TableRow key={r.id} onClick={() => onPick(r.original.seq)} className={cn("cursor-pointer", selected === r.original.seq && "bg-accent")}>
                {r.getVisibleCells().map((c) => <TableCell key={c.id} className="py-1.5">{flexRender(c.column.columnDef.cell, c.getContext())}</TableCell>)}
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
    </div>
  )
}
