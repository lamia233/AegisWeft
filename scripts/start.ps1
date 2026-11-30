# Starts the API (127.0.0.1:8000) and the web UI (127.0.0.1:5173) in two windows. Local only.
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$root'; .\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$root\frontend'; npm run dev"
Write-Host "API: http://127.0.0.1:8000/docs   UI: http://127.0.0.1:5173"
