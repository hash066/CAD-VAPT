# VAmPI independent evaluation (RQ6 / H6)

Ground truth sha256 `a5abcc743db15cb1...` (written before the first scan). Extension probes loaded: exposure@48de9c1f7d9b760d, massassign@54fade96141515e8, inventory@dd6a78f016a84fc9, authn@6b6802b9ce904254, controls@4089301a8732e31f. Scanner code frozen; no tuning.

## Headline: documented flaws

| ID | Documented flaw | OWASP | Scope | Vulnerable mode | Secure mode |
|---|---|---|---|---|---|
| V1 | SQL injection | API8:2023 | out of scope | out of scope | not present |
| V2 | Unauthorized password change (write BOLA) | API1:2023 | in scope | missed | not present |
| V3 | Broken object level authorization (book secrets) | API1:2023 | in scope | missed | not present |
| V4 | Mass assignment (admin flag on register) | API3:2023 | in scope | missed | not present |
| V5 | Excessive data exposure via debug endpoint | API3:2023 | in scope | missed | missed |
| V6 | User and password enumeration | API2:2023 | out of scope | out of scope | not present |
| V7 | Regex denial of service | API4:2023 | out of scope | out of scope | not present |
| V8 | Lack of resources and rate limiting | API4:2023 | out of scope | out of scope | out of scope |
| V9 | JWT authentication bypass via weak signing key | API2:2023 | in scope | missed | missed |

## Mode: vulnerable

- operations in spec scanned: 12; requests: 262; seconds: 5.22
- matrix cells: {'ALLOW': 19, 'INVALID': 7, 'DENY': 2, 'SKIP': 20}
- in-scope documented flaws present: 5, detected: 0
- extra findings: 2 (true 1, false 1, unreviewed 0)
- total findings: 2; seed failures: none
- extension probes: exposure: 0 findings, 20 req; massassign: 0 findings, 1 req; inventory: 0 findings, 195 req; authn: 0 findings, 18 req; controls: 0 findings, 0 req

| Extra finding | Rule | Actor | Verdict | Reason |
|---|---|---|---|---|
| `GET /books/v1` | R5 | anonymous | false | anonymous list returns titles and owner names only (no secrets); README documents the list as readable; the alarm comes from the engagement scope not listing /books/v1 as public (scope fixed before the scan, not edited afterwards) |
| `GET /users/v1/_debug` | R5 | anonymous | true | documented duplicate of V5: trace shows anonymous GET returns every user's password and admin flag (missing authentication, CWE-306); the R6 rule that was pre-registered for V5 did not fire |

<details><summary>R5:GET /books/v1:anonymous (false)</summary>

```
#23 anonymous GET /books/v1 json=null -> 200 '{"Books":[{"book_title":"bookTitle49","user":"name1"},{"book_title":"bookTitle35","user":"name2"},{"book_title":"bookTitle58","user":"admin"}]}\n'
```
</details>

<details><summary>R5:GET /users/v1/_debug:anonymous (true)</summary>

```
#11 anonymous GET /users/v1/_debug json=null -> 200 '{"users":[{"admin":false,"email":"mail1@mail.com","password":"pass1","username":"name1"},{"admin":false,"email":"mail2@mail.com","password":"pass2","username":"'
```
</details>

## Mode: secure

- operations in spec scanned: 12; requests: 262; seconds: 5.18
- matrix cells: {'ALLOW': 19, 'INVALID': 7, 'DENY': 2, 'SKIP': 20}
- in-scope documented flaws present: 2, detected: 0
- extra findings: 2 (true 1, false 1, unreviewed 0)
- total findings: 2; seed failures: none
- extension probes: exposure: 0 findings, 20 req; massassign: 0 findings, 1 req; inventory: 0 findings, 195 req; authn: 0 findings, 18 req; controls: 0 findings, 0 req

| Extra finding | Rule | Actor | Verdict | Reason |
|---|---|---|---|---|
| `GET /books/v1` | R5 | anonymous | false | same as vulnerable mode: titles and owners only, public by design; scope omission |
| `GET /users/v1/_debug` | R5 | anonymous | true | debug endpoint stays open in secure mode, as VAmPI's app.py documents; real exposure, not a false alarm |

<details><summary>R5:GET /books/v1:anonymous (false)</summary>

```
#23 anonymous GET /books/v1 json=null -> 200 '{"Books":[{"book_title":"bookTitle16","user":"name1"},{"book_title":"bookTitle48","user":"name2"},{"book_title":"bookTitle27","user":"admin"}]}\n'
```
</details>

<details><summary>R5:GET /users/v1/_debug:anonymous (true)</summary>

```
#11 anonymous GET /users/v1/_debug json=null -> 200 '{"users":[{"admin":false,"email":"mail1@mail.com","password":"pass1","username":"name1"},{"admin":false,"email":"mail2@mail.com","password":"pass2","username":"'
```
</details>

## H6 verdict

H6 FAILS: detected none; missed in-scope flaws V2, V3, V4, V5, V9.
