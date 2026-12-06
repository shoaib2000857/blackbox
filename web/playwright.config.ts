import { defineConfig, devices } from "@playwright/test"

const PORT = 8011

export default defineConfig({
  testDir: "e2e",
  fullyParallel: true,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? "github" : "list",
  use: { baseURL: `http://localhost:${PORT}`, trace: "retain-on-failure" },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 } } }],
  // seeds a fresh store with `blackbox demo`, then serves the built console (run `npm run build` first)
  webServer: { command: `node e2e/serve.mjs ${PORT}`, url: `http://localhost:${PORT}/api/stats`, reuseExistingServer: false, timeout: 90_000 },
})
