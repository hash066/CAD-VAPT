# Overnight-capable real agent loop. Does not invent patches.
# Usage: .\scripts\run_agent_batch.ps1 -Max 2
#        .\scripts\run_agent_batch.ps1 -Max 300 -Provider claude_code
param(
    [int]$Max = 2,
    [string]$Providers = "claude_code,nebius"
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$env:PYTHONPATH = $root
python -m agents.run_batch --max $Max --providers $Providers
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
python -m agents.ingest
python -m agents.inventory
