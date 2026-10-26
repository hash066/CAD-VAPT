# CAD-VAPT Action

Writes a `cad-vapt-testplan.json` (schema_version 1.0.0) for a pull request: which
security tests to run for the change between the PR's base and head commits.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `strategy` | `cad_d` | `b1`, `b2`, `b3`, `cad_a`, `cad_b`, `cad_c`, `cad_d`, plus optional `b5`, `b6` |
| `app-root` | `.` | Application directory, relative to the repo |
| `parent` / `child` | PR base / head SHA | Override the commits to compare |
| `run` | `false` | If `true`, also run the selected pytest files |

Output: `testplan-path` (path to `cad-vapt-testplan.json`).

## Example: a consumer repo (app at the repo root)

In this repo the workflow uses `app-root: apps/a1-notes-api`. In a repo where the
application is at the root, use `app-root: "."`:

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0          # required: the tool needs the base commit
- uses: ./.github/actions/cad-vapt
  with:
    strategy: cad_d
    app-root: "."
```