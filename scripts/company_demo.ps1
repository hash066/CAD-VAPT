$Host.UI.RawUI.WindowTitle = "CAD-VAPT company demo"

$root = "D:\Leave\EL\VAPT"
Set-Location $root
$env:PYTHONPATH = "$root;$root\mcp"
$env:CAD_VAPT_WORKSPACE = $root
try {
    $Host.UI.RawUI.BufferSize = New-Object Management.Automation.Host.Size(140, 3000)
    [Console]::SetWindowSize(140, 40)
} catch {}
Clear-Host

function Wait-Sec([int]$n) { Start-Sleep -Seconds $n }
function Note([string]$t) {
    Write-Host ""
    Write-Host $t -ForegroundColor Yellow
}

Note 'Company walkthrough: we own the tests. CAD-VAPT only chooses which ones to run.'
Note 'App: FastAPI notes API. Tests live in tests/property - IDOR, auth, upload.'
Note 'We do not scan the internet. Local paths only.'
Wait-Sec 6

Note '1. CLI - same entry CI uses'
Write-Host 'PS> python -m cad_vapt --help' -ForegroundColor Green
python -m cad_vapt --help
Wait-Sec 5

Note '2. Select tests for the notes API. b1 = full property suite. Default product strategy is cad_d.'
Write-Host 'PS> python -m cad_vapt --parent-dir apps/a1-notes-api --child-dir apps/a1-notes-api --strategy b1 --validate --quiet --out docs/demo/_record/cad-vapt-testplan.json' -ForegroundColor Green
python -m cad_vapt --parent-dir apps/a1-notes-api --child-dir apps/a1-notes-api --strategy b1 --validate --quiet --out docs/demo/_record/cad-vapt-testplan.json
Wait-Sec 3

Note '3. TestPlan JSON - schema 1.0.0. This is the artifact CI uploads.'
Write-Host 'PS> python docs/demo/print_plan.py docs/demo/_record/cad-vapt-testplan.json' -ForegroundColor Green
python docs/demo/print_plan.py docs/demo/_record/cad-vapt-testplan.json
Wait-Sec 8

Note '4. JavaScript app: tests are listed. --run only executes pytest files that exist.'
Write-Host 'PS> python -m cad_vapt --parent-dir examples/express-notes --child-dir examples/express-notes --strategy b1 --quiet --out docs/demo/_record/express-testplan.json' -ForegroundColor Green
python -m cad_vapt --parent-dir examples/express-notes --child-dir examples/express-notes --strategy b1 --quiet --out docs/demo/_record/express-testplan.json
python docs/demo/print_plan.py docs/demo/_record/express-testplan.json
Wait-Sec 6

Note '5. Same engine from Cursor MCP. Local workspace paths only.'
Write-Host 'PS> python docs/demo/print_mcp.py' -ForegroundColor Green
python docs/demo/print_mcp.py
Wait-Sec 6

Note '6. GitHub Action on every PR. run defaults to false. fetch-depth 0 is required.'
Write-Host 'PS> Get-Content .github\workflows\cad-vapt.yml' -ForegroundColor Green
Get-Content .github\workflows\cad-vapt.yml
Wait-Sec 8

Note 'Next: local dashboard at http://127.0.0.1:8765 - same select_from_dirs call.'
Wait-Sec 5
