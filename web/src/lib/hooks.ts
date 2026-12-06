import { useEffect } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { api, type BBEvent, type RunDetail } from "./api"

/** Fetch a run, then tail its log over SSE while it's still recording. */
export function useRun(id: string | undefined) {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ["run", id], queryFn: () => api.run(id!), enabled: !!id })
  const live = !!q.data && !q.data.events.some((e) => e.type === "run_end")

  useEffect(() => {
    if (!id || !live) return
    const es = new EventSource(api.streamUrl(id, 0))
    let n = 0
    es.onmessage = (m) => {
      const e = JSON.parse(m.data) as BBEvent
      n++
      for (const k of ["input", "output"]) if (e[k] && "inline" in e[k]) e[k] = { h: e[k].h, value: e[k].inline }
      qc.setQueryData<RunDetail>(["run", id], (old) => {
        if (!old || n <= old.events.length) return old
        return { ...old, events: [...old.events, e] }
      })
      if (e.type === "run_end") {
        es.close()
        qc.invalidateQueries({ queryKey: ["runs"] })
        qc.invalidateQueries({ queryKey: ["stats"] })
        qc.invalidateQueries({ queryKey: ["run", id] })
      }
    }
    return () => es.close()
  }, [id, live, qc])

  return q
}

export const useRuns = (q: string) =>
  useQuery({ queryKey: ["runs", q], queryFn: () => api.runs(q), refetchInterval: 4000, placeholderData: (p) => p })

export const useStats = () => useQuery({ queryKey: ["stats"], queryFn: api.stats, refetchInterval: 4000 })
