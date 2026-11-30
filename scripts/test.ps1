# Runs lint, backend tests, frontend type-check, unit tests and build. Add -E2E to also run Playwright.
param([switch]$E2E)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m pytest -q
Push-Location frontend
npm run typecheck; if ($LASTEXITCODE) { throw "typecheck failed" }
npm test; if ($LASTEXITCODE) { throw "vitest failed" }
npm run build; if ($LASTEXITCODE) { throw "build failed" }
if ($E2E) { npx playwright install chromium; npm run e2e; if ($LASTEXITCODE) { throw "e2e failed" } }
Pop-Location
Write-Host "All checks passed."
