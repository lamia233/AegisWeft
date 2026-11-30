# One-time local setup for Windows PowerShell. Run from the project root: .\scripts\setup.ps1
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)
if (-not (Get-Command python -ErrorAction SilentlyContinue)) { throw "Python 3.12+ is required" }
if (-not (Test-Path .venv)) { python -m venv .venv }
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt -r requirements-dev.txt
if (-not (Test-Path .env)) { Copy-Item .env.example .env; Write-Host "Created .env from .env.example" }
.\.venv\Scripts\python.exe -m alembic upgrade head
Push-Location frontend
npm install
Pop-Location
Write-Host "Setup complete. Start with .\scripts\start.ps1"
