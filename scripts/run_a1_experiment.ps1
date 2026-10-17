# Run the A1 CAD experiment (B1–B3, CAD-A–D) in an isolated work dir.
# Does not require Docker. Leaves apps/a1-notes-api at v0.
param(
    [string]$Transitions = "1,2,3,4,5",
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

$Out = Join-Path $Root "data\runs\a1_experiment.csv"
$args = @(
    "-m", "pipeline.experiment",
    "--repo", $Root,
    "--out", $Out,
    "--transitions", $Transitions,
    "--strategies", $Strategies
)
if ($DryRun) { $args += "--dry-run" }

Push-Location $Root
try {
    & $Python @args
    $code = $LASTEXITCODE
}
finally {
    Pop-Location
    # Safety: restore live A1 tree if a previous apply-level leaked.
    $apply = Join-Path $Root "scripts\apply_a1_transition.ps1"
    if (Test-Path $apply) {
        & $apply -N 0
    }
}
exit $code
