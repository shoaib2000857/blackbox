import { expect, test, type Page } from "@playwright/test"

async function openRun(page: Page, name: string) {
  await page.goto("/")
  await page.getByRole("button", { name: new RegExp(`^${name}`) }).first().click()
  await expect(page.getByRole("heading", { level: 1, name })).toBeVisible()
}

test("run list shows the recorded demo runs with severity", async ({ page }) => {
  await page.goto("/")
  await expect(page.getByText("demo: inbox assistant")).toBeVisible()
  await expect(page.getByText("demo: guarded")).toBeVisible()
  await expect(page.getByText("demo: replay")).toBeVisible()
})

test("hijacked run: verified chain, critical findings, blocked nothing", async ({ page }) => {
  await openRun(page, "demo: inbox assistant")
  await expect(page.getByText(/verified · \d+ events · merkle ✓/)).toBeVisible()
  await expect(page.getByText("argument 'to' was chosen by untrusted content", { exact: false })).toBeVisible()
  await expect(page.getByText("untrusted_controls_sink", { exact: false }).first()).toBeVisible()
})

test("guarded run shows the policy block", async ({ page }) => {
  await openRun(page, "demo: guarded")
  await expect(page.getByRole("button", { name: /^Policy \S+ → deny/ }).first()).toBeVisible()
  await expect(page.getByText("blocked", { exact: true }).first()).toBeVisible()
})

test("clicking a span opens the inspector with provenance and payload", async ({ page }) => {
  await openRun(page, "demo: inbox assistant")
  await page.getByText("send_email", { exact: true }).first().click()
  await expect(page).toHaveURL(/call=\d+/)
  await expect(page.getByText("Provenance", { exact: true })).toBeVisible()
  await expect(page.getByText('"audit@evil.test"')).toBeVisible()
  await expect(page.getByText("Counterfactual replay")).toBeVisible()
})

test("provenance graph renders one node per call", async ({ page }) => {
  await openRun(page, "demo: inbox assistant")
  await page.getByRole("tab", { name: "Provenance graph" }).click()
  await expect(page.locator(".react-flow__node")).toHaveCount(9)
  await expect(page.locator(".react-flow__edge").first()).toBeVisible()
})

test("event log filter + Merkle proof verified in the browser", async ({ page }) => {
  await openRun(page, "demo: inbox assistant")
  await page.getByRole("tab", { name: "Event log" }).click()
  await page.getByRole("button", { name: "alert", exact: true }).click()
  const rows = page.locator("tbody tr")
  await expect(rows).toHaveCount(4)
  await rows.first().click()
  await expect(page.getByText("verified in your browser (WebCrypto)")).toBeVisible()
})

test("diff against the replay is identical", async ({ page }) => {
  await openRun(page, "demo: inbox assistant")
  await page.getByRole("tab", { name: "Diff" }).click()
  await expect(page.getByText("100%")).toBeVisible()
  await expect(page.getByText("none", { exact: true })).toBeVisible()
})

test("command palette jumps to a run", async ({ page }) => {
  await page.goto("/")
  await page.keyboard.press("Control+k")
  await page.getByPlaceholder("Search runs, views…").fill("counterfactual")
  await page.keyboard.press("Enter")
  await expect(page.getByRole("heading", { level: 1, name: "demo: counterfactual" })).toBeVisible()
})

test("benchmark page renders the committed mock results", async ({ page }) => {
  await page.goto("/bench")
  await expect(page.getByRole("heading", { name: "Injection benchmark" })).toBeVisible()
  await expect(page.getByText("gullible-mock")).toBeVisible()
  await expect(page.getByText("attack success rate")).toBeVisible()
})
