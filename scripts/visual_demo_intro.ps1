$Host.UI.RawUI.WindowTitle = "CAD-VAPT visual demo"
$root = "D:\Leave\EL\VAPT"
Set-Location $root
$env:PYTHONPATH = $root
try {
    $Host.UI.RawUI.BufferSize = New-Object Management.Automation.Host.Size(120, 3000)
    [Console]::SetWindowSize(120, 32)
} catch {}
Clear-Host

function Wait-Sec([int]$n) { Start-Sleep -Seconds $n }
function Note([string]$t) {
    Write-Host ""
    Write-Host $t -ForegroundColor Yellow
}

Note 'Cursor agent: code changed under apps/a1-notes-api. Select tests, then open one terminal per VAPT tool.'
Note 'Loopback only. Missing binaries skip. Nessus is import JSON, not auto-start.'
Wait-Sec 4

Note '1. Select TestPlan (strategy b1 so the tables fill)'
Write-Host 'PS> python -m cad_vapt --strategy b1 --parent-dir apps/a1-notes-api --child-dir apps/a1-notes-api --validate --quiet --out docs/demo/_record/cad-vapt-testplan.json' -ForegroundColor Green
python -m cad_vapt --strategy b1 --parent-dir apps/a1-notes-api --child-dir apps/a1-notes-api --validate --quiet --out docs/demo/_record/cad-vapt-testplan.json
Wait-Sec 2

Note '2. Property tests the company already owns'
python docs/demo/print_plan.py docs/demo/_record/cad-vapt-testplan.json
Wait-Sec 6

Note '3. Agent prompts pytest, Semgrep, nmap, ZAP, Nessus import, OSV — each in a new console.'
Write-Host 'PS> python -m cad_vapt --strategy b1 --parent-dir apps/a1-notes-api --child-dir apps/a1-notes-api --retest --visual' -ForegroundColor Green
Wait-Sec 4
Write-Host 'Opening tool terminals now...' -ForegroundColor Cyan
Wait-Sec 2
