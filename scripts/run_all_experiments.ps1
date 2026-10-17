# Run CAD experiments for a1|a2|a3|a4. Isolated copies; restore live trees to v0.
# Does not call LLMs. Does not invent Semgrep/ZAP. Skips apps with no fixtures.
param(
    [string]$Apps = "a1,a2,a3,a4",
    [string]$Strategies = "b1,b2,b3,cad_a,cad_b,cad_c,cad_d",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$env:PYTHONPATH = $Root

if (Test-Path (Join-Path $Root ".venv\Scripts\python.exe")) {
    $Python = Join-Path $Root ".venv\Scripts\python.exe"
} else {
    $Python = "python"
}

function Restore-LiveV0 {
    foreach ($scriptName in @("apply_a1_transition.ps1", "apply_a2_transition.ps1", "apply_a3_transition.ps1", "apply_a4_transition.ps1")) {
        $apply = Join-Path $Root "scripts\$scriptName"
        if (Test-Path $apply) {
            & $apply -N 0
        }
    }
}

Push-Location $Root
try {
    $appList = @($Apps.Split(",") | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    foreach ($app in $appList) {
        Write-Host "=== experiment --app $app ==="
        $expArgs = @(
            "-m", "pipeline.experiment",
            "--repo", $Root,
            "--app", $app,
            "--strategies", $Strategies
        )
        if ($DryRun) { $expArgs += "--dry-run" }
        & $Python @expArgs
        if ($LASTEXITCODE -ne 0) {
            throw "pipeline.experiment --app $app exited $LASTEXITCODE"
        }
    }

    Write-Host "=== metrics ==="
    & $Python -m pipeline.metrics --repo $Root
    if ($LASTEXITCODE -ne 0) { throw "pipeline.metrics exited $LASTEXITCODE" }

    Write-Host "=== paper tables ==="
    & $Python -m analysis.paper_tables --repo $Root
    if ($LASTEXITCODE -ne 0) { throw "analysis.paper_tables exited $LASTEXITCODE" }
}
finally {
    Pop-Location
    Restore-LiveV0
}
