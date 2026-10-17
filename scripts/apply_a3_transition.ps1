# Apply one A3 fixture onto apps/a3-docs-api from v0 (git apply, no commit).
# Independent patches: only one may be applied at a time.
# -RunTests applies the document IDOR (N=8) unless -N is set, runs pytest, then restores v0.
param(
    [ValidateRange(0, 10)]
    [int]$N = 0,
    [switch]$RunTests
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$App = Join-Path $Root "apps\a3-docs-api"
$Fix = Join-Path $Root "data\fixtures\a3\transitions"
$Runs = Join-Path $Root "data\runs"
$LevelFile = Join-Path $Runs "a3_applied_level.txt"
$Stamp = Get-Date -Format "yyyyMMdd-HHmmss"

New-Item -ItemType Directory -Force -Path $Runs | Out-Null

$Patches = @(
    @{ N = 1; File = "01-cabinet-summary.patch" },
    @{ N = 2; File = "02-rename-document.patch" },
    @{ N = 3; File = "03-cabinet-stats.patch" },
    @{ N = 4; File = "04-document-labels.patch" },
    @{ N = 5; File = "05-admin-documents.patch" },
    @{ N = 6; File = "06-quota.patch" },
    @{ N = 7; File = "07-extra-upload-tests.patch" },
    @{ N = 8; File = "08-document-idor.patch" },
    @{ N = 9; File = "09-cabinet-idor.patch" },
    @{ N = 10; File = "10-upload-path.patch" }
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

function Restore-V0 {
    $level = Get-Level
    if ($level -eq 0) { return }
    $p = $Patches[$level - 1]
    $path = Join-Path $Fix $p.File
    Write-Host "RESTORE A3 v0 (reverse $($p.File))"
    Invoke-GitApply -PatchPath $path -Reverse
    Set-Level 0
}

function Apply-Level([int]$Target) {
    $current = Get-Level
    if ($Target -eq $current) {
        Write-Host "Already at level $Target"
        return
    }
    if ($current -ne 0) {
        Restore-V0
    }
    if ($Target -eq 0) { return }
    $p = $Patches[$Target - 1]
    $path = Join-Path $Fix $p.File
    Write-Host "APPLY $($p.File)"
    Invoke-GitApply -PatchPath $path
    Set-Level $Target
}

if (Test-Path (Join-Path $Root ".venv\Scripts\python.exe")) {
    $Python = Join-Path $Root ".venv\Scripts\python.exe"
}
else {
    $Python = "python"
}

$current = Get-Level
Write-Host "A3 current level=$current target=$N"

if ($RunTests) {
    $applyN = $N
    if ($applyN -eq 0) { $applyN = 8 }
    Apply-Level $applyN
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
transition_target=$applyN
applied_level=$(Get-Level)
pytest_run=True
pytest_exit=$pytestExit
utc=$Stamp
note=Independent human patches. -RunTests restores v0. N=8 is document IDOR NATURAL_REGRESSION.
"@
    Set-Content -Path (Join-Path $Runs "a3_transition_${applyN}_$Stamp.txt") -Value $record -Encoding utf8
    Set-Content -Path (Join-Path $Runs "a3_transition_last.txt") -Value $record -Encoding utf8
    if ($null -ne $pytestExit) {
        Set-Content -Path (Join-Path $Runs "a3_transition_${applyN}_pytest_exit.txt") -Value "$pytestExit" -Encoding ascii
    }
    Write-Host "A3 restored to v0. pytest exit: $pytestExit"
    exit $pytestExit
}

Apply-Level $N
$finalLevel = Get-Level
$record = @"
transition_target=$N
applied_level=$finalLevel
pytest_run=False
pytest_exit=
utc=$Stamp
note=A3 fixtures are independent of v0. Use -N 0 to restore v0.
"@
Set-Content -Path (Join-Path $Runs "a3_transition_${N}_$Stamp.txt") -Value $record -Encoding utf8
Set-Content -Path (Join-Path $Runs "a3_transition_last.txt") -Value $record -Encoding utf8
Write-Host "A3 applied_level=$finalLevel"
exit 0
