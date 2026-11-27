# Five-minute demo

Before the demo (one time):

```powershell
cd CAD-VAPT
python -m venv .venv
.\.venv\Scripts\pip install -r apps\a1-notes-api\requirements.txt pyyaml
.\.venv\Scripts\python -m authz.analyze          # results tab (needs data/authz/study)
```

Open two terminals.

**Terminal 1: start the console**

```powershell
.\.venv\Scripts\python -m authz ui
```

Open http://127.0.0.1:8765. The first load lists every version and takes about
30 seconds; later loads are cached.

## 1. The baseline is clean (30 s)

Pick **A1 Notes API**, version **v0**, and click **Run scan**.

What to say: "It logged in as alice, bob, admin and anonymous, created private
notes for each of them, and tried every endpoint as everyone against everyone's
notes. Grey filled squares are access that really happened and is allowed:
own notes, and the admin. Outlines are denials. No red means no violations."

## 2. A change that breaks access control (90 s)

Pick **Add note sharing · NATURAL_REGRESSION** and click **Run scan**.

* Point at the sentence above the matrix: 8 violations, 16 cells that moved
  from denied to confirmed.
* Red squares with a ring were denied in v0. The new `/notes/{id}/share`
  endpoint is itself correctly owner-gated, but the refactor dropped the
  ownership check from `GET`, `PUT`, `DELETE` and the upload route.
* Click **BOLA: bob can DELETE ... on alice's notes**. The evidence shows bob's
  `DELETE` returning 204, then alice's own read-back returning 404. "It doesn't
  trust the 204; it checks that alice's note is actually gone."
* Click **Copy** on the proof of concept.

## 3. Same thing over real HTTP (60 s)

**Terminal 2**

```powershell
.\.venv\Scripts\python -m authz serve-target --target configs\targets\a1.yaml --patch data\fixtures\a1\transitions\01-a1-p1-share.patch --port 8000
```

In the console, enter `http://127.0.0.1:8000` in **Live URL** and run the scan.
You get the same 8 findings, this time over the network. Then run the copied PoC in Terminal 2:

```powershell
$env:TOKEN_BOB = (Invoke-RestMethod -Method Post http://127.0.0.1:8000/auth/login -ContentType application/json -Body '{"username":"bob","password":"bobpass"}').access_token
curl.exe -s http://127.0.0.1:8000/notes/<id from the PoC> -H "Authorization: Bearer $env:TOKEN_BOB"
```

Bob gets alice's note.

## 4. Why not just swap tokens? (60 s)

Pick a **Seeded authorization bugs** entry with `SOFT_DENY`. The guard now
answers `200 {"detail":"ok"}` but still blocks the action.

* CAD-VAPT reports nothing: the matrix shows amber dashed cells, meaning a 2xx
  with no observable effect.
* A token-swap tool flags every one of those cells. Open the **Study results**
  tab for the numbers across all versions.

## 5. AI agents (30 s)

Pick an **AI agent changes** entry. The prompt the agent was given is shown
under the selector. Use the study tab to show how many agent patches applied,
booted, and passed the access-control diff.

## Likely questions

* *Does it need source code?* No. It uses only the OpenAPI document and test
  accounts. Source is only used by the evaluation's mutation and truth oracle.
* *How do you know findings are real?* A separate white-box oracle reads the
  database and the uploaded files and checks that another user's rows were
  disclosed or changed. The study reports precision and recall against it.
* *What can it miss?* Bugs that only trigger for specific identifier values.
  The `ID_CONFUSION` mutants compare the object id with the user id, and the
  canaries never hit that coincidence. The hand-written tests catch it only
  because a seeded note happens to have id 1, which is also alice's user id.
