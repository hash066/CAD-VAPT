# Real Claude Code transitions. Default: 2 prompts (budget). Does not invent patches.
param(
    [string]$App = "a1",
    [string[]]$PromptIds = @("a1-p1", "a1-p4"),
    [string]$Provider = "claude_code",
    [string]$Model = "haiku"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$env:PYTHONPATH = $Root
$env:CAD_VAPT_CLAUDE_MODEL = $Model
$Python = if (Test-Path "$Root\.venv\Scripts\python.exe") { "$Root\.venv\Scripts\python.exe" } else { "python" }

Write-Host "Paper-scale agent batch: provider=$Provider model=$Model n=$($PromptIds.Count)"
Write-Host "Live apps/ trees are NOT modified. Worktrees under data/worktrees/"

$failed = 0
foreach ($pid in $PromptIds) {
    Write-Host "=== $App $pid ==="
    & $Python -m agents.run_transition --app $App --prompt-id $pid --provider $Provider --model $Model
    if ($LASTEXITCODE -ne 0) {
        Write-Host "transition $pid exited $LASTEXITCODE (recorded; not faked)"
        $failed++
    }
}
exit $(if ($failed -gt 0) { 1 } else { 0 })
