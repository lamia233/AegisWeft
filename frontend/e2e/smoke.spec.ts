import { expect, test } from "@playwright/test";

test("bootstrap, load synthetic demo, browse core pages", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByText("Create the first local administrator")).toBeVisible();
  await page.getByLabel("Display name").fill("E2E Admin");
  await page.getByLabel("Email").fill("e2e@example.com");
  await page.getByLabel("Password").fill("e2e-password-123");
  await page.getByRole("button", { name: "Create admin" }).click();
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();

  await page.getByRole("button", { name: "Load synthetic demo data" }).click();
  await expect(page.getByText(/sessions are SYNTHETIC demo data/)).toBeVisible();

  await page.getByRole("link", { name: "Session Explorer" }).click();
  await expect(page.getByText("SYNTHETIC", { exact: true }).first()).toBeVisible();
  await page.locator("td a").first().click();
  await expect(page.getByText("Candidate MITRE ATT&CK mappings")).toBeVisible();

  await page.getByRole("button", { name: "Investigate with Copilot" }).click();
  await expect(page.getByText(/LLM provider: (Not Configured|Disabled)/)).toBeVisible();
  await page.getByLabel("Message").fill("What was downloaded?");
  await page.getByRole("button", { name: "Send" }).click();
  await expect(page.getByText("llm_not_configured")).toBeVisible();

  for (const [link, heading] of [["MITRE ATT&CK", "MITRE ATT&CK Explorer"], ["LLM Security Lab", "LLM Security Evaluation Lab"],
    ["Benchmark Datasets", "Benchmark Dataset Manager"], ["Settings & Health", "Settings & System Health"], ["Audit Logs", "Audit Logs"],
    ["Threat Intelligence", "Threat Intelligence"], ["Event Timeline", "Event Timeline"], ["Knowledge Base", "Knowledge Base"],
    ["Research Analytics", "Research Analytics"], ["Sensors", "Sensor Management"], ["Live Attack Monitor", "Live Attack Monitor"]]) {
    await page.getByRole("link", { name: link, exact: true }).click();
    await expect(page.getByRole("heading", { name: heading })).toBeVisible();
  }
  await page.getByRole("link", { name: "Settings & Health", exact: true }).click();
  await expect(page.getByText("MODEL STATUS: NOT TRAINED")).toBeVisible();
});
