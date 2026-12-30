# Task sheet: independent fault author (about 90 minutes)

You are helping a security-testing study. You will write faults that a careless developer could introduce into small web APIs. Your faults will be used to test detection tools that you must not see. This is why the rules below matter: if you look at the tools, your faults stop being independent.

## What you may open
Only these folders inside the project: `apps/a1-notes-api`, `apps/a2-tasks-api`, `apps/a3-docs-api`, `apps/a4-heldout-api`, `apps/a5-library-api`, `apps/a6-helpdesk-api`. Read the app code and their `tests/property` files.

## What you must not open
`pipeline/`, `scripts/`, `data/`, `docs/`, `paper/`, `labeling/`, `tests/` (the top-level one), `configs/`. Do not ask anyone what the tools detect.

## What to do
For each app, write 6 faults (36 in total is plenty). A fault is one or more exact text replacements in an app file that make access control weaker or wrong, while the app still starts. Use your own ideas. Good sources: the OWASP API Security Top 10 (broken object-level authorization, broken function-level authorization, mass assignment, broken authentication), and your own experience of how real bugs look. At least half of your faults must be something other than deleting a check, for example comparing the wrong field, using the wrong role name, trusting a value from the request, checking after the action instead of before, or adding a new route that forgets the check.

Also write 2 harmless edits per app (rename a variable, add a comment, raise a length limit) that must not change behaviour.

## Format
One JSON file named `blind_faults_human.json` (this exact name, so the evaluation picks it up), saved in `data/fixtures/blind/`. Use ids that start with `h`, and the same app keys a1 to a6, shaped like this:

```json
{"author_note": "your name or initials, date",
 "apps": {"a1": [
   {"id": "h1-a1-01", "class": "wrong role name", "owasp": "API5:2023",
    "description": "one sentence",
    "edits": [{"file": "app/main.py", "old": "exact existing text", "new": "replacement text"}]}
 ]}}
```

Rules for `old`: it must appear exactly once in that file, copied exactly (the files use Windows line endings, write multi-line text with normal newlines and it will still match). Controls use `"class": "benign"`. After writing, check that the app still imports: copy the app folder somewhere, apply your edit by hand, and run `python -c "import app.main"` there.

## Afterwards
Send the file to the project owner. State your name and whether you looked at any forbidden folder (it is fine to say yes, we will note it).
