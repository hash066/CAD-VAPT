# Coding agents

Budget-first. **Do not invent trajectories.**

| Provider | When it runs | Cost |
|----------|----------------|------|
| **Claude Code** (`haiku`, `--max-turns 8`) | Default. Uses your existing `claude` login. Isolated copy under `data/worktrees/`. | Cheapest Claude Code slot; 2 prompts per batch by default |
| **Nebius one-shot** | Only if `NEBIUS_API_KEY` is set. OpenAI-compatible `chat/completions`, unified diff, `git apply`. No agent loop. | Typically cheaper per token than Opus; skipped if no key |

## Run a real transition

```powershell
cd D:\Leave\EL\VAPT
$env:PYTHONPATH = "D:\Leave\EL\VAPT"
python -m agents.run_batch --max 2 --provider claude_code
python -m agents.ingest
python -m agents.inventory
# overnight (real Haiku only; does not invent CSVs):
.\scripts\run_agent_batch.ps1 -Max 300 -Provider claude_code
```

Outputs (only after a real CLI return):

```
agents/trajectories/<app>/<prompt-id>/<provider>/<utc>/
  prompt.txt
  provider.json      # stdout/stderr from claude or Nebius
  resulting.patch    # git diff; empty means the agent did not change files
  pytest.json
  meta.json          # origin=agent_claude_code, fake=false
```

Live `apps/` trees are **not** modified.

## Not executed until you see meta.json

Human fixture patches under `data/fixtures/` stay `origin: synthetic_human_patch`. They are not agent output.

## Nebius (optional)

```powershell
$env:NEBIUS_API_KEY = "..."   # you must paste this; it is not in the repo
$env:NEBIUS_MODEL = "Qwen/Qwen2.5-Coder-32B-Instruct"
python -m agents.run_transition --app a1 --prompt-id a1-p1 --provider nebius
```

No key ⇒ skip, not a fake success.
