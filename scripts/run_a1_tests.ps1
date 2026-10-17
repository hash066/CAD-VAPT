# Run A1 security-property tests on Windows (local venv / TestClient).
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$App = Join-Path $Root "apps\a1-notes-api"
Set-Location $App

if (Test-Path (Join-Path $Root ".venv\Scripts\python.exe")) {
    $Python = Join-Path $Root ".venv\Scripts\python.exe"
} elseif (Test-Path (Join-Path $App ".venv\Scripts\python.exe")) {
    $Python = Join-Path $App ".venv\Scripts\python.exe"
} else {
    $Python = "python"
}

& $Python -m pytest tests/property -q
exit $LASTEXITCODE
