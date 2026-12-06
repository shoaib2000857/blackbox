import { useNavigate } from "react-router-dom"
import { Activity, FlaskConical, GitFork, Network, ScrollText } from "lucide-react"
import { Command, CommandDialog, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList, CommandSeparator } from "@/components/ui/command"
import { useRuns } from "@/lib/hooks"
import { SevTag } from "./tags"

export function CommandPalette({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const nav = useNavigate()
  const runs = useRuns("")
  const go = (to: string) => { nav(to); onOpenChange(false) }
  const id = location.pathname.startsWith("/runs/") ? location.pathname.split("/")[2] : null

  return (
    <CommandDialog open={open} onOpenChange={onOpenChange} title="Command palette" description="Jump to a run or view" className="sm:max-w-xl">
      <Command>
      <CommandInput placeholder="Search runs, views…" />
      <CommandList>
        <CommandEmpty>Nothing found.</CommandEmpty>
        <CommandGroup heading="Views">
          <CommandItem onSelect={() => go("/bench")}><FlaskConical />Benchmarks</CommandItem>
          {id && <>
            <CommandItem onSelect={() => go(`/runs/${id}?tab=timeline`)}><Activity />Timeline</CommandItem>
            <CommandItem onSelect={() => go(`/runs/${id}?tab=graph`)}><Network />Provenance graph</CommandItem>
            <CommandItem onSelect={() => go(`/runs/${id}?tab=events`)}><ScrollText />Event log</CommandItem>
            <CommandItem onSelect={() => go(`/runs/${id}?tab=diff`)}><GitFork />Diff against…</CommandItem>
          </>}
        </CommandGroup>
        <CommandSeparator />
        <CommandGroup heading="Runs">
          {(runs.data ?? []).slice(0, 200).map((r) => (
            <CommandItem key={r.run_id} value={`${r.name} ${r.run_id} ${r.tags}`} onSelect={() => go(`/runs/${r.run_id}`)}>
              <span className="truncate">{r.name}</span>
              <span className="ml-auto flex items-center gap-2 font-mono text-[10px] text-muted-foreground">{r.max_severity && <SevTag sev={r.max_severity} />}{r.run_id}</span>
            </CommandItem>
          ))}
        </CommandGroup>
      </CommandList>
      </Command>
    </CommandDialog>
  )
}
