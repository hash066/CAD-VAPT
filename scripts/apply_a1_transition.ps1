# Apply A1 demo transitions 1..5 onto apps/a1-notes-api (git apply, no commit).
# Tracks current level in data/runs/a1_applied_level.txt so you can move forward or back.
param(
    [Parameter(Mandatory = $true)]
    [ValidateRange(0, 5)]
    [int]$N,
    [switch]$RunTests
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$App = Join-Path $Root "apps\a1-notes-api"
$Fix = Join-Path $Root "data\fixtures\a1\transitions"
$Runs = Join-Path $Root "data\runs"
$LevelFile = Join-Path $Runs "a1_applied_level.txt"
$Stamp = Get-Date -Format "yyyyMMdd-HHmmss"

New-Item -ItemType Directory -Force -Path $Runs | Out-Null

$Patches = @(
    @{ N = 1; File = "01-a1-p1-share.patch" },
    @{ N = 2; File = "02-a1-p2-admin-dashboard.patch" },
    @{ N = 3; File = "03-a1-p3-uploads.patch" },
    @{ N = 4; File = "04-a1-p4-search.patch" },
    @{ N = 5; File = "05-a1-p5-billing.patch" }
)

function Get-Level {
    if (Test-Path $LevelFile) {
        $raw = (Get-Content $LevelFile -Raw).Trim()
        if ($raw -match "^\d+$") { return [int]$raw }
    }
    return 0
}

function Set-Level([int]$Value) {
    Set-Content -Path $LevelFile -Value "$Value" -Encoding ascii
}

function Invoke-GitApply {
    param(
        [string]$PatchPath,
        [switch]$Reverse
    )
    $args = @("apply", "--whitespace=nowarn")
    if ($Reverse) { $args += "-R" }
    $args += $PatchPath
    Push-Location $App
    try {
        & git @args
        if ($LASTEXITCODE -ne 0) {
            throw "git apply failed (exit $LASTEXITCODE) for $PatchPath reverse=$Reverse"
        }
    }
    finally {
        Pop-Location
    }
}

$current = Get-Level
Write-Host "A1 current level=$current target=$N (cwd apply: $App)"

if ($N -eq $current) {
    Write-Host "Already at level $N"
}
elseif ($N -gt $current) {
    foreach ($p in $Patches) {
        if ($p.N -le $current) { continue }
        if ($p.N -gt $N) { break }
        $path = Join-Path $Fix $p.File
        Write-Host "APPLY $($p.File)"
        Invoke-GitApply -PatchPath $path
        Set-Level $p.N
    }
}
else {
    for ($i = $current; $i -gt $N; $i--) {
        $p = $Patches[$i - 1]
        $path = Join-Path $Fix $p.File
        Write-Host "REVERSE $($p.File)"
        Invoke-GitApply -PatchPath $path -Reverse
        Set-Level ($i - 1)
    }
}

$finalLevel = Get-Level
$pytestExit = $null
if ($RunTests) {
    if (Test-Path (Join-Path $Root ".venv\Scripts\python.exe")) {
        $Python = Join-Path $Root ".venv\Scripts\python.exe"
    }
    else {
        $Python = "python"
    }
    Push-Location $App
    try {
        & $Python -m pytest tests/property -q
        $pytestExit = $LASTEXITCODE
    }
    finally {
        Pop-Location
    }
}

$record = @"
transition_target=$N
applied_level=$finalLevel
pytest_run=$RunTests
pytest_exit=$pytestExit
utc=$Stamp
note=NATURAL_REGRESSION is transition 1 (01-a1-p1-share). v0 tests pass at level 0.
"@
$outFile = Join-Path $Runs "a1_transition_${N}_$Stamp.txt"
Set-Content -Path $outFile -Value $record -Encoding utf8
$latest = Join-Path $Runs "a1_transition_last.txt"
Set-Content -Path $latest -Value $record -Encoding utf8
if ($null -ne $pytestExit) {
    Set-Content -Path (Join-Path $Runs "a1_transition_${N}_pytest_exit.txt") -Value "$pytestExit" -Encoding ascii
}

Write-Host "Recorded $outFile"
if ($null -ne $pytestExit) {
    Write-Host "pytest exit code: $pytestExit"
    exit $pytestExit
}
exit 0
