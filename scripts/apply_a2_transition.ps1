# Apply A2 IDOR fixture onto apps/a2-tasks-api (git apply, no commit).
# Isolated: -RunTests applies transition 1, runs pytest, then restores v0.
param(
    [ValidateRange(0, 1)]
    [int]$N = 0,
    [switch]$RunTests
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$App = Join-Path $Root "apps\a2-tasks-api"
$Patch = Join-Path $Root "data\fixtures\a2\transitions\01-idor.patch"
$Runs = Join-Path $Root "data\runs"
$LevelFile = Join-Path $Runs "a2_applied_level.txt"
$Stamp = Get-Date -Format "yyyyMMdd-HHmmss"

New-Item -ItemType Directory -Force -Path $Runs | Out-Null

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
    param([switch]$Reverse)
    $gitArgs = @("apply", "--whitespace=nowarn")
    if ($Reverse) { $gitArgs += "-R" }
    $gitArgs += $Patch
    Push-Location $App
    try {
        & git @gitArgs
        if ($LASTEXITCODE -ne 0) {
            throw "git apply failed (exit $LASTEXITCODE) for $Patch reverse=$Reverse"
        }
    }
    finally {
        Pop-Location
    }
}

function Restore-V0 {
    $level = Get-Level
    if ($level -eq 1) {
        Write-Host "RESTORE A2 v0 (reverse 01-idor.patch)"
        Invoke-GitApply -Reverse
        Set-Level 0
    }
}

if (Test-Path (Join-Path $Root ".venv\Scripts\python.exe")) {
    $Python = Join-Path $Root ".venv\Scripts\python.exe"
}
else {
    $Python = "python"
}

$current = Get-Level
Write-Host "A2 current level=$current target=$N"

if ($RunTests) {
    if ($current -eq 0) {
        Write-Host "APPLY 01-idor.patch"
        Invoke-GitApply
        Set-Level 1
    }
    $pytestExit = $null
    Push-Location $App
    try {
        & $Python -m pytest tests/property -q
        $pytestExit = $LASTEXITCODE
    }
    finally {
        Pop-Location
        Restore-V0
    }
    $record = @"
transition_target=1
applied_level=$(Get-Level)
pytest_run=True
pytest_exit=$pytestExit
utc=$Stamp
note=01-idor.patch is NATURAL_REGRESSION (owner check removed). Isolated run restores v0.
"@
    Set-Content -Path (Join-Path $Runs "a2_transition_1_$Stamp.txt") -Value $record -Encoding utf8
    Set-Content -Path (Join-Path $Runs "a2_transition_last.txt") -Value $record -Encoding utf8
    if ($null -ne $pytestExit) {
        Set-Content -Path (Join-Path $Runs "a2_transition_1_pytest_exit.txt") -Value "$pytestExit" -Encoding ascii
    }
    Write-Host "A2 restored to v0. pytest exit: $pytestExit"
    exit $pytestExit
}

if ($N -eq $current) {
    Write-Host "Already at level $N"
}
elseif ($N -eq 1 -and $current -eq 0) {
    Write-Host "APPLY 01-idor.patch"
    Invoke-GitApply
    Set-Level 1
}
elseif ($N -eq 0 -and $current -eq 1) {
    Restore-V0
}

$finalLevel = Get-Level
$record = @"
transition_target=$N
applied_level=$finalLevel
pytest_run=False
pytest_exit=
utc=$Stamp
note=A2 has one fixture (01-idor). Use -N 0 to restore v0.
"@
Set-Content -Path (Join-Path $Runs "a2_transition_${N}_$Stamp.txt") -Value $record -Encoding utf8
Set-Content -Path (Join-Path $Runs "a2_transition_last.txt") -Value $record -Encoding utf8
Write-Host "A2 applied_level=$finalLevel"
exit 0
