import { lazy, Suspense, useEffect, useState } from "react"
import { Route, Routes } from "react-router-dom"
import { Radio } from "lucide-react"
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable"
import { Sidebar } from "@/components/Sidebar"
import { CommandPalette } from "@/components/CommandPalette"
import { RunPage } from "@/pages/RunPage"
const BenchPage = lazy(() => import("@/pages/BenchPage").then((m) => ({ default: m.BenchPage })))

function Home() {
  return (
    <div className="grid h-full place-items-center p-10">
      <div className="max-w-md text-center">
        <div className="mx-auto grid size-14 place-items-center rounded-2xl border bg-card/70"><Radio className="size-6 text-primary" /></div>
        <h1 className="mt-5 text-xl font-semibold tracking-tight">No run selected</h1>
        <p className="mt-2 text-sm leading-relaxed text-muted-foreground">
          Pick a run on the left or press <kbd className="rounded border bg-muted px-1.5 font-mono text-xs">Ctrl K</kbd>. Record one with{" "}
          <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-foreground">blackbox demo</code> or point any agent at{" "}
          <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-foreground">blackbox proxy</code>.
        </p>
      </div>
    </div>
  )
}

export default function App() {
  const [palette, setPalette] = useState(false)
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setPalette((o) => !o) } }
    addEventListener("keydown", onKey)
    return () => removeEventListener("keydown", onKey)
  }, [])

  return (
    <div className="h-screen overflow-hidden">
      <ResizablePanelGroup orientation="horizontal">
        <ResizablePanel defaultSize="22" minSize="16" maxSize="34"><Sidebar onPalette={() => setPalette(true)} /></ResizablePanel>
        <ResizableHandle />
        <ResizablePanel defaultSize="78">
          <main className="h-full min-h-0">
            <Routes>
              <Route path="/" element={<Home />} />
              <Route path="/runs/:id" element={<RunPage />} />
              <Route path="/bench" element={<Suspense><BenchPage /></Suspense>} />
            </Routes>
          </main>
        </ResizablePanel>
      </ResizablePanelGroup>
      <CommandPalette open={palette} onOpenChange={setPalette} />
    </div>
  )
}
