# Why companies use CAD-VAPT with several coding agents

Companies already let **more than one** coding agent touch the same repo: Claude Code / Copilot on laptops, a cheaper OpenAI-compatible coder (Nebius, vLLM, Bedrock) in CI, maybe a second model for bulk refactors. Each agent writes a **different diff** for the same ticket. Authz bugs show up as *omitted owner checks*, not as a red scanner finding on the files the agent touched.

CAD-VAPT is the **PR gate that does not care which agent authored the patch**. On `parent → child` it emits a TestPlan (`schema_version` `1.0.0`) and you run **your** IDOR/upload tests, Semgrep paths, and loopback DAST allow-list. That is integrable (CLI/SDK/GitHub Action). It is not a hosted pentest.

## What multiple agents give you in the product

| Agent | Typical company use | What CAD-VAPT does with its patch |
|--------|---------------------|-----------------------------------|
| Claude Code (Haiku) | Interactive feature work | Same `cad-vapt --strategy cad_d` on the PR |
| Nebius (Qwen coder) | Cheap bulk / overnight edits on isolated worktrees | Same TestPlan schema; origin tagged `agent_nebius` for audit |
| Human or other IDE | Mixed PRs | Same selector; no vendor lock-in to one LLM |

Without a selector, every agent PR either **rescans the whole app** (slow, ignored) or **scans only changed files** (misses IDOR tests that never import those files — that is the CAD-A miss we already measured). Multi-agent is why a **stable JSON TestPlan** matters: CI is identical whether Haiku or Qwen opened the PR.

## What this repo measures (research, not a sales claim)

Same prompt (e.g. “add note sharing”) run by Claude Code **and** Nebius produces two child trees. The selector is scored on both. That answers: *does cheap one-shot Qwen need a larger test set than Haiku, or does CAD-D still hit the IDOR oracle?* We only count rows with `fake: false` and a nonempty `resulting.patch`.

## What you wire on Monday

```powershell
python -m cad_vapt --strategy cad_d --parent $BASE --child $HEAD --app-root . --validate --run --out cad-vapt-testplan.json
```

Or the composite GitHub Action. Bring your tests (`docs/INTEGRATION.md`). Do not point scanners at third-party hosts.
