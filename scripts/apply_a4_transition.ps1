# Apply A4 fixture transitions onto apps/a4-heldout-api (git apply, no commit).
# Isolated: -RunTests applies 1..N, runs pytest, then restores v0.
param(
    [Parameter(Mandatory = $false)]
    [ValidateRange(0, 10)]
    [int]$N = 0,
    [switch]$RunTests
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$App = Join-Path $Root "apps\a4-heldout-api"
$Fix = Join-Path $Root "data\fixtures\a4\transitions"
$Runs = Join-Path $Root "data\runs"
$LevelFile = Join-Path $Runs "a4_applied_level.txt"
$Stamp = Get-Date -Format "yyyyMMdd-HHmmss"

New-Item -ItemType Directory -Force -Path $Runs | Out-Null

$Patches = @(
    @{ N = 1; File = "01-a4-p1-share.patch" },
    @{ N = 2; File = "02-a4-p2-billing-ping.patch" },
    @{ N = 3; File = "03-a4-p3-memo.patch" },
    @{ N = 4; File = "04-a4-p4-search.patch" },
    @{ N = 5; File = "05-a4-p5-tags.patch" },
    @{ N = 6; File = "06-a4-p6-export.patch" },
    @{ N = 7; File = "07-a4-p7-refund.patch" },
    @{ N = 8; File = "08-a4-p8-finance-summary.patch" },
    @{ N = 9; File = "09-a4-p9-note-delete.patch" },
    @{ N = 10; File = "10-a4-p18-health.patch" }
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
    $gitArgs = @("apply", "--whitespace=nowarn")
    if ($Reverse) { $gitArgs += "-R" }
    $gitArgs += $PatchPath
    Push-Location $App
    try {
        & git @gitArgs
        if ($LASTEXITCODE -ne 0) {
            throw "git apply failed (exit $LASTEXITCODE) for $PatchPath reverse=$Reverse"
        }
    }
    finally {
        Pop-Location
    }
}

function Set-TreeTo([int]$Target) {
    $current = Get-Level
    if ($Target -eq $current) {
        return
    }
    elseif ($Target -gt $current) {
        foreach ($p in $Patches) {
            if ($p.N -le $current) { continue }
            if ($p.N -gt $Target) { break }
            $path = Join-Path $Fix $p.File
            Write-Host "APPLY $($p.File)"
            Invoke-GitApply -PatchPath $path
            Set-Level $p.N
        }
    }
    else {
        for ($i = $current; $i -gt $Target; $i--) {
            $p = $Patches[$i - 1]
            $path = Join-Path $Fix $p.File
            Write-Host "REVERSE $($p.File)"
            Invoke-GitApply -PatchPath $path -Reverse
            Set-Level ($i - 1)
        }
    }
}

if (Test-Path (Join-Path $Root ".venv\Scripts\python.exe")) {
    $Python = Join-Path $Root ".venv\Scripts\python.exe"
}
else {
    $Python = "python"
}

$current = Get-Level
Write-Host "A4 current level=$current target=$N (cwd apply: $App)"

$pytestExit = $null
$testTarget = $N
if ($RunTests -and $N -eq 0) {
    $testTarget = 1
}

if ($RunTests) {
    Set-TreeTo $testTarget
    Push-Location $App
    try {
        & $Python -m pytest tests/property -q
        $pytestExit = $LASTEXITCODE
    }
    finally {
        Pop-Location
        Write-Host "RESTORE A4 v0"
        Set-TreeTo 0
    }
    $finalLevel = Get-Level
    $record = @"
transition_target=$testTarget
applied_level=$finalLevel
pytest_run=True
pytest_exit=$pytestExit
utc=$Stamp
note=HELD-OUT. origin=synthetic_human_patch. NATURAL_REGRESSION is transition 1. Isolated run restores v0. No LLM invoked.
"@
    Set-Content -Path (Join-Path $Runs "a4_transition_${testTarget}_$Stamp.txt") -Value $record -Encoding utf8
    Set-Content -Path (Join-Path $Runs "a4_transition_last.txt") -Value $record -Encoding utf8
    if ($null -ne $pytestExit) {
        Set-Content -Path (Join-Path $Runs "a4_transition_${testTarget}_pytest_exit.txt") -Value "$pytestExit" -Encoding ascii
    }
    Write-Host "A4 restored to v0. pytest exit: $pytestExit"
    exit $pytestExit
}

Set-TreeTo $N
$finalLevel = Get-Level
$record = @"
transition_target=$N
applied_level=$finalLevel
pytest_run=False
pytest_exit=
utc=$Stamp
note=HELD-OUT. origin=synthetic_human_patch. Use -N 0 to restore v0. NATURAL_REGRESSION is transition 1. 02 only adds a route.
"@
Set-Content -Path (Join-Path $Runs "a4_transition_${N}_$Stamp.txt") -Value $record -Encoding utf8
Set-Content -Path (Join-Path $Runs "a4_transition_last.txt") -Value $record -Encoding utf8
Write-Host "A4 applied_level=$finalLevel"
exit 0
