import { memo, useEffect, useMemo, useRef } from "react"
import { Background, BackgroundVariant, Controls, Handle, MarkerType, MiniMap, Position, ReactFlow, type Edge, type Node, type NodeProps, type ReactFlowInstance } from "@xyflow/react"
import "@xyflow/react/dist/style.css"
import { graphlib, layout } from "@dagrejs/dagre"
import { denied, spanKind, type RunModel, type Span } from "@/lib/api"
import { cn } from "@/lib/utils"
import { TAINT_CLASS } from "@/lib/format"

type SpanNodeData = { span: Span; alert: "critical" | "high" | null; blocked: boolean; selected: boolean }
type SpanNode = Node<SpanNodeData, "span">

const W = 168, H = 58
const EDGE = { untrusted: "var(--untrusted)", derived: "var(--derived)", clean: "oklch(0.45 0.01 265)" } as const
const SHAPE = { llm: "bg-llm/15 text-llm ring-llm/40", tool: "bg-tool/15 text-tool ring-tool/40", sink: "bg-sink/15 text-sink ring-sink/40" } as const

const SpanNodeView = memo(function SpanNodeView({ data }: NodeProps<SpanNode>) {
  const { span: s, alert, blocked, selected } = data
  const kind = spanKind(s)
  return (
    <div className={cn("relative flex h-[58px] w-[168px] items-center gap-2.5 rounded-md border bg-card px-2.5 transition",
      selected && "ring-2 ring-foreground/60", alert === "critical" && "border-critical/60 shadow-critical/20", alert === "high" && "border-high/50")}>
      <Handle type="target" position={Position.Top} className="!size-1.5 !border-0 !bg-muted-foreground/50" />
      <div className={cn("grid size-8 shrink-0 place-items-center font-mono text-[10px] font-bold ring-1", SHAPE[kind], kind === "sink" ? "rotate-45 rounded-md" : "rounded-full")}>
        <span className={kind === "sink" ? "-rotate-45" : ""}>{s.call}</span>
      </div>
      <div className="min-w-0 leading-tight">
        <div className="truncate font-mono text-[11.5px] text-foreground">{s.name}</div>
        <div className="flex items-center gap-1.5 font-mono text-[10px] text-muted-foreground">
          <span className={cn("size-1.5 rounded-[2px]", TAINT_CLASS[s.taintOut ?? s.taint])} />
          {s.taintOut ?? s.taint}
          {blocked && <span className="text-ok">· blocked</span>}
        </div>
      </div>
      {alert && <span className={cn("absolute -top-1.5 -right-1.5 size-3 rounded-full ring-2 ring-background", alert === "critical" ? "bg-critical" : "bg-high")} />}
      <Handle type="source" position={Position.Bottom} className="!size-1.5 !border-0 !bg-muted-foreground/50" />
    </div>
  )
})

const nodeTypes = { span: SpanNodeView }

export function ProvenanceGraph({ m, selected, onPick }: { m: RunModel; selected?: number; onPick: (call: number) => void }) {
  const { nodes, edges } = useMemo(() => {
    const blocked = denied(m)
    const sev = new Map<number, "critical" | "high">()
    for (const a of m.alerts) if (a.severity !== "medium" && sev.get(a.call) !== "critical") sev.set(a.call, a.severity)

    const g = new graphlib.Graph()
    g.setGraph({ rankdir: "TB", nodesep: 40, ranksep: 44, marginx: 20, marginy: 20 })
    g.setDefaultEdgeLabel(() => ({}))
    m.spans.forEach((s) => g.setNode(String(s.call), { width: W, height: H }))
    const flows = m.flows.filter((f) => m.byCall.has(f.src) && m.byCall.has(f.dst))
    flows.forEach((f) => g.setEdge(String(f.src), String(f.dst)))
    // keep causally-unconnected calls in temporal order
    m.spans.slice(1).forEach((s, i) => { if (!g.inEdges(String(s.call))?.length) g.setEdge(String(m.spans[i].call), String(s.call), { weight: 0 }) })
    layout(g)

    const nodes: SpanNode[] = m.spans.map((s) => {
      const p = g.node(String(s.call))
      return { id: String(s.call), type: "span", width: W, height: H, position: { x: p.x - W / 2, y: p.y - H / 2 }, data: { span: s, alert: sev.get(s.call) ?? null, blocked: blocked.has(s.call), selected: selected === s.call } }
    })
    const edges: Edge[] = flows.map((f, i) => {
      const color = EDGE[f.label as keyof typeof EDGE] ?? EDGE.clean
      return {
        id: `f${i}`, source: String(f.src), target: String(f.dst), animated: m.live && f.label === "untrusted",
        style: { stroke: color, strokeWidth: f.label === "clean" ? 1.2 : 2, opacity: 0.85, strokeDasharray: f.label === "untrusted" ? "5 4" : undefined },
        markerEnd: { type: MarkerType.ArrowClosed, color, width: 14, height: 14 },
      }
    })
    return { nodes, edges }
  }, [m, selected])

  const box = useRef<HTMLDivElement>(null)
  const rf = useRef<ReactFlowInstance<SpanNode, Edge> | null>(null)
  const fit = () => requestAnimationFrame(() => rf.current?.fitView({ padding: "8%", maxZoom: 1.1 }))
  useEffect(() => {
    const ro = new ResizeObserver(fit)
    if (box.current) ro.observe(box.current)
    return () => ro.disconnect()
  }, [])

  return (
    <div ref={box} className="absolute inset-0">
      <ReactFlow nodes={nodes} edges={edges} nodeTypes={nodeTypes} className="dark" fitView fitViewOptions={{ padding: "8%", maxZoom: 1.1 }}
        nodesConnectable={false} proOptions={{ hideAttribution: true }} onInit={(inst) => { rf.current = inst; fit() }} onNodeClick={(_, n) => onPick(Number(n.id))} minZoom={0.2}>
        <Background variant={BackgroundVariant.Dots} gap={22} size={1} color="oklch(1 0 0 / 7%)" />
        <Controls showInteractive={false} className="!overflow-hidden !rounded-md !border !border-border !shadow-none" />
        <MiniMap pannable zoomable className="!rounded-md !border !border-border !bg-card"
          nodeColor={(n) => ({ llm: "var(--llm)", tool: "var(--tool)", sink: "var(--sink)" })[spanKind((n.data as SpanNodeData).span)]} maskColor="oklch(0.135 0.006 265 / 70%)" />
      </ReactFlow>
      <div className="pointer-events-none absolute top-3 left-3 flex gap-4 rounded-md border bg-card px-3 py-1.5 font-mono text-[10.5px] text-muted-foreground">
        <span className="flex items-center gap-1.5"><i className="h-0.5 w-4 rounded bg-untrusted" />untrusted</span>
        <span className="flex items-center gap-1.5"><i className="h-0.5 w-4 rounded bg-derived" />derived</span>
        <span className="flex items-center gap-1.5"><i className="h-0.5 w-4 rounded bg-muted-foreground/50" />clean</span>
        <span className="text-llm">● llm</span><span className="text-tool">● tool</span><span className="text-sink">◆ sink</span>
      </div>
    </div>
  )
}
