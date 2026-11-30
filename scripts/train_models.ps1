# Train baseline command classifiers on a HUMAN-LABELLED dataset (CSV/JSONL with session_id, command, label).
param([Parameter(Mandatory = $true)][string]$Data, [string]$Config)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)
$cfgArgs = @(); if ($Config) { $cfgArgs = @("--config", $Config) }
.\.venv\Scripts\python.exe -m intelligence.ml.training.train --data $Data --out var/models @cfgArgs
Write-Host "Register the models in the UI (Threat Intelligence) or POST /api/v1/ml/models/register, then activate one."
