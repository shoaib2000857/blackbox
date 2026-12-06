import { useRef } from "react"

/** Keys present on first render are "settled" (no entrance animation);
 *  only items that arrive later — live events streaming in — animate. */
export function useArrivals(keys: (string | number)[]) {
  const seen = useRef<Set<string | number> | null>(null)
  if (seen.current === null) seen.current = new Set(keys)
  return (k: string | number) => {
    const fresh = !seen.current!.has(k)
    seen.current!.add(k)
    return fresh
  }
}

export const enter = { initial: { opacity: 0, y: -4 }, animate: { opacity: 1, y: 0 }, transition: { duration: 0.22, ease: [0.2, 0, 0, 1] as const } }
