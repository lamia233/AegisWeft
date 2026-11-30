import { defineConfig } from "@playwright/test";

// Starts an isolated backend (fresh SQLite in var/e2e) and the Vite dev server.
const py = process.platform === "win32" ? ".venv\\Scripts\\python.exe" : ".venv/bin/python";
export default defineConfig({
  testDir: "./e2e",
  timeout: 60_000,
  use: { baseURL: "http://127.0.0.1:5173", trace: "retain-on-failure" },
  webServer: [
    {
      command: `${py} -m uvicorn backend.main:app --host 127.0.0.1 --port 8000`,
      cwd: "..",
      url: "http://127.0.0.1:8000/api/v1/health",
      reuseExistingServer: false,
      env: { AEGIS_DATA_DIR: "var/e2e", AEGIS_LLM_PROVIDER: "disabled" },
    },
    { command: "npm run dev", url: "http://127.0.0.1:5173", reuseExistingServer: false },
  ],
});
