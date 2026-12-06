// Seed a throwaway store with `blackbox demo`, then serve the built console from it (Playwright webServer).
import { execFileSync, spawn } from "node:child_process"
import { rmSync } from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"

const here = path.dirname(fileURLToPath(import.meta.url))
const root = path.resolve(here, "../..")
const store = path.resolve(here, ".store")
const env = { ...process.env, BLACKBOX_STORE: store, PYTHONIOENCODING: "utf-8" }

rmSync(store, { recursive: true, force: true })
execFileSync("python", ["-m", "blackbox", "--store", store, "demo"], { cwd: root, env, stdio: "ignore" })
const srv = spawn("python", ["-m", "uvicorn", "--app-dir", root, "server:app", "--port", process.argv[2] ?? "8011"], { cwd: root, env, stdio: "inherit" })
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => { srv.kill(); process.exit(0) })
srv.on("exit", (code) => process.exit(code ?? 0))
