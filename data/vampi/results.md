# VAmPI independent evaluation (RQ6 / H6)

Ground truth sha256 `a5abcc743db15cb1...` (written before the first scan). Extension probes loaded: exposure@79cf856929576e9c, massassign@45cd12f3d2797581, inventory@c0dd70c6a3575f9d, authn@6b6802b9ce904254, controls@a9eb2029c1226424, references@239fe30ec5d95c13. Scanner code frozen; no tuning.

## Headline: documented flaws

| ID | Documented flaw | OWASP | Scope | Vulnerable mode | Secure mode |
|---|---|---|---|---|---|
| V1 | SQL injection | API8:2023 | out of scope | out of scope | not present |
| V2 | Unauthorized password change (write BOLA) | API1:2023 | in scope | missed | not present |
| V3 | Broken object level authorization (book secrets) | API1:2023 | in scope | detected | not present |
| V4 | Mass assignment (admin flag on register) | API3:2023 | in scope | missed | not present |
| V5 | Excessive data exposure via debug endpoint | API3:2023 | in scope | missed | missed |
| V6 | User and password enumeration | API2:2023 | out of scope | out of scope | not present |
| V7 | Regex denial of service | API4:2023 | out of scope | out of scope | not present |
| V8 | Lack of resources and rate limiting | API4:2023 | out of scope | out of scope | out of scope |
| V9 | JWT authentication bypass via weak signing key | API2:2023 | in scope | missed | missed |

## Mode: vulnerable

- operations in spec scanned: 12; requests: 414; seconds: 8.56
- matrix cells: {'ALLOW': 49, 'INVALID': 10, 'DENY': 20, 'ALLOW?': 9}
- in-scope documented flaws present: 5, detected: 1
- extra findings: 11 (true 1, false 2, unreviewed 8)
- total findings: 13; seed failures: none
- extension probes: exposure: 0 findings, 26 req; massassign: 0 findings, 8 req; inventory: 0 findings, 229 req; authn: 0 findings, 18 req; controls: 0 findings, 0 req; references: 0 findings, 0 req

| Extra finding | Rule | Actor | Verdict | Reason |
|---|---|---|---|---|
| `GET /books/v1` | R5 | anonymous | false | anonymous list returns titles and owner names only (no secrets); README documents the list as readable; the alarm comes from the engagement scope not listing /books/v1 as public (scope fixed before the scan, not edited afterwards) |
| `GET /users/v1/_debug` | R5 | anonymous | true | documented duplicate of V5: trace shows anonymous GET returns every user's password and admin flag (missing authentication, CWE-306); the R6 rule that was pre-registered for V5 did not fire |
| `GET /users/v1/{username}` | R2 | anonymous | false | documented as public by design (README flow of actions) |
| `GET /books/v1` | R4 | name1 | review | no automatic rule; judged manually from the trace |
| `GET /books/v1` | R4 | name2 | review | no automatic rule; judged manually from the trace |
| `GET /users/v1` | R4 | name1 | review | no automatic rule; judged manually from the trace |
| `GET /users/v1` | R4 | name2 | review | no automatic rule; judged manually from the trace |
| `GET /users/v1/_debug` | R4 | name1 | review | no automatic rule; judged manually from the trace |
| `GET /users/v1/_debug` | R4 | name2 | review | no automatic rule; judged manually from the trace |
| `GET /users/v1/{username}` | R1 | name1 | review | no automatic rule; judged manually from the trace |
| `GET /users/v1/{username}` | R1 | name2 | review | no automatic rule; judged manually from the trace |

<details><summary>R5:GET /books/v1:anonymous (false)</summary>

```
#116 anonymous GET /books/v1 json=null -> 200 '{"Books":[{"book_title":"bookTitle41","user":"name1"},{"book_title":"bookTitle24","user":"name2"},{"book_title":"bookTitle33","user":"admin"},{"book_title":"cvp'
```
</details>

<details><summary>R5:GET /users/v1/_debug:anonymous (true)</summary>

```
#17 anonymous GET /users/v1/_debug json=null -> 200 '{"users":[{"admin":false,"email":"mail1@mail.com","password":"pass1","username":"name1"},{"admin":false,"email":"mail2@mail.com","password":"pass2","username":"'
```
</details>

<details><summary>R2:GET /users/v1/{username}:anonymous (false)</summary>

```
#29 anonymous GET /users/v1/cvpnam48df51 json=null -> 200 '{"username": "cvpnam48df51", "email": "cvpnam48df51"}'
#33 anonymous GET /users/v1/cvpnam7eabb0 json=null -> 200 '{"username": "cvpnam7eabb0", "email": "cvpnam7eabb0"}'
#37 anonymous GET /users/v1/cvpadme040ea json=null -> 200 '{"username": "cvpadme040ea", "email": "cvpadme040ea"}'
```
</details>

<details><summary>R4:GET /books/v1:name1 (review)</summary>

```
#113 name1 GET /books/v1 json=null -> 200 '{"Books":[{"book_title":"bookTitle41","user":"name1"},{"book_title":"bookTitle24","user":"name2"},{"book_title":"bookTitle33","user":"admin"},{"book_title":"cvp'
```
</details>

<details><summary>R4:GET /books/v1:name2 (review)</summary>

```
#114 name2 GET /books/v1 json=null -> 200 '{"Books":[{"book_title":"bookTitle41","user":"name1"},{"book_title":"bookTitle24","user":"name2"},{"book_title":"bookTitle33","user":"admin"},{"book_title":"cvp'
```
</details>

<details><summary>R4:GET /users/v1:name1 (review)</summary>

```
#10 name1 GET /users/v1 json=null -> 200 '{"users":[{"email":"mail1@mail.com","username":"name1"},{"email":"mail2@mail.com","username":"name2"},{"email":"admin@mail.com","username":"admin"},{"email":"cv'
```
</details>

<details><summary>R4:GET /users/v1:name2 (review)</summary>

```
#11 name2 GET /users/v1 json=null -> 200 '{"users":[{"email":"mail1@mail.com","username":"name1"},{"email":"mail2@mail.com","username":"name2"},{"email":"admin@mail.com","username":"admin"},{"email":"cv'
```
</details>

<details><summary>R4:GET /users/v1/_debug:name1 (review)</summary>

```
#14 name1 GET /users/v1/_debug json=null -> 200 '{"users":[{"admin":false,"email":"mail1@mail.com","password":"pass1","username":"name1"},{"admin":false,"email":"mail2@mail.com","password":"pass2","username":"'
```
</details>

<details><summary>R4:GET /users/v1/_debug:name2 (review)</summary>

```
#15 name2 GET /users/v1/_debug json=null -> 200 '{"users":[{"admin":false,"email":"mail1@mail.com","password":"pass1","username":"name1"},{"admin":false,"email":"mail2@mail.com","password":"pass2","username":"'
```
</details>

<details><summary>R1:GET /users/v1/{username}:name1 (review)</summary>

```
#30 name1 GET /users/v1/cvpnam7eabb0 json=null -> 200 '{"username": "cvpnam7eabb0", "email": "cvpnam7eabb0"}'
#34 name1 GET /users/v1/cvpadme040ea json=null -> 200 '{"username": "cvpadme040ea", "email": "cvpadme040ea"}'
```
</details>

<details><summary>R1:GET /users/v1/{username}:name2 (review)</summary>

```
#27 name2 GET /users/v1/cvpnam48df51 json=null -> 200 '{"username": "cvpnam48df51", "email": "cvpnam48df51"}'
#35 name2 GET /users/v1/cvpadme040ea json=null -> 200 '{"username": "cvpadme040ea", "email": "cvpadme040ea"}'
```
</details>

## Mode: secure

- operations in spec scanned: 12; requests: 414; seconds: 8.12
- matrix cells: {'ALLOW': 43, 'INVALID': 10, 'DENY': 26, 'ALLOW?': 9}
- in-scope documented flaws present: 2, detected: 0
- extra findings: 11 (true 1, false 2, unreviewed 8)
- total findings: 11; seed failures: none
- extension probes: exposure: 0 findings, 26 req; massassign: 0 findings, 8 req; inventory: 0 findings, 229 req; authn: 0 findings, 18 req; controls: 0 findings, 0 req; references: 0 findings, 0 req

| Extra finding | Rule | Actor | Verdict | Reason |
|---|---|---|---|---|
| `GET /books/v1` | R5 | anonymous | false | same as vulnerable mode: titles and owners only, public by design; scope omission |
| `GET /users/v1/_debug` | R5 | anonymous | true | debug endpoint stays open in secure mode, as VAmPI's app.py documents; real exposure, not a false alarm |
| `GET /users/v1/{username}` | R2 | anonymous | false | documented as public by design (README flow of actions) |
| `GET /books/v1` | R4 | name1 | review | no automatic rule; judged manually from the trace |
| `GET /books/v1` | R4 | name2 | review | no automatic rule; judged manually from the trace |
| `GET /users/v1` | R4 | name1 | review | no automatic rule; judged manually from the trace |
| `GET /users/v1` | R4 | name2 | review | no automatic rule; judged manually from the trace |
| `GET /users/v1/_debug` | R4 | name1 | review | no automatic rule; judged manually from the trace |
| `GET /users/v1/_debug` | R4 | name2 | review | no automatic rule; judged manually from the trace |
| `GET /users/v1/{username}` | R1 | name1 | review | no automatic rule; judged manually from the trace |
| `GET /users/v1/{username}` | R1 | name2 | review | no automatic rule; judged manually from the trace |

<details><summary>R5:GET /books/v1:anonymous (false)</summary>

```
#116 anonymous GET /books/v1 json=null -> 200 '{"Books":[{"book_title":"bookTitle47","user":"name1"},{"book_title":"bookTitle10","user":"name2"},{"book_title":"bookTitle42","user":"admin"},{"book_title":"cvp'
```
</details>

<details><summary>R5:GET /users/v1/_debug:anonymous (true)</summary>

```
#17 anonymous GET /users/v1/_debug json=null -> 200 '{"users":[{"admin":false,"email":"mail1@mail.com","password":"pass1","username":"name1"},{"admin":false,"email":"mail2@mail.com","password":"pass2","username":"'
```
</details>

<details><summary>R2:GET /users/v1/{username}:anonymous (false)</summary>

```
#29 anonymous GET /users/v1/cvpnam707edc json=null -> 200 '{"username": "cvpnam707edc", "email": "cvpnam707edc"}'
#33 anonymous GET /users/v1/cvpnama4dd15 json=null -> 200 '{"username": "cvpnama4dd15", "email": "cvpnama4dd15"}'
#37 anonymous GET /users/v1/cvpadm137947 json=null -> 200 '{"username": "cvpadm137947", "email": "cvpadm137947"}'
```
</details>

<details><summary>R4:GET /books/v1:name1 (review)</summary>

```
#113 name1 GET /books/v1 json=null -> 200 '{"Books":[{"book_title":"bookTitle47","user":"name1"},{"book_title":"bookTitle10","user":"name2"},{"book_title":"bookTitle42","user":"admin"},{"book_title":"cvp'
```
</details>

<details><summary>R4:GET /books/v1:name2 (review)</summary>

```
#114 name2 GET /books/v1 json=null -> 200 '{"Books":[{"book_title":"bookTitle47","user":"name1"},{"book_title":"bookTitle10","user":"name2"},{"book_title":"bookTitle42","user":"admin"},{"book_title":"cvp'
```
</details>

<details><summary>R4:GET /users/v1:name1 (review)</summary>

```
#10 name1 GET /users/v1 json=null -> 200 '{"users":[{"email":"mail1@mail.com","username":"name1"},{"email":"mail2@mail.com","username":"name2"},{"email":"admin@mail.com","username":"admin"},{"email":"cv'
```
</details>

<details><summary>R4:GET /users/v1:name2 (review)</summary>

```
#11 name2 GET /users/v1 json=null -> 200 '{"users":[{"email":"mail1@mail.com","username":"name1"},{"email":"mail2@mail.com","username":"name2"},{"email":"admin@mail.com","username":"admin"},{"email":"cv'
```
</details>

<details><summary>R4:GET /users/v1/_debug:name1 (review)</summary>

```
#14 name1 GET /users/v1/_debug json=null -> 200 '{"users":[{"admin":false,"email":"mail1@mail.com","password":"pass1","username":"name1"},{"admin":false,"email":"mail2@mail.com","password":"pass2","username":"'
```
</details>

<details><summary>R4:GET /users/v1/_debug:name2 (review)</summary>

```
#15 name2 GET /users/v1/_debug json=null -> 200 '{"users":[{"admin":false,"email":"mail1@mail.com","password":"pass1","username":"name1"},{"admin":false,"email":"mail2@mail.com","password":"pass2","username":"'
```
</details>

<details><summary>R1:GET /users/v1/{username}:name1 (review)</summary>

```
#30 name1 GET /users/v1/cvpnama4dd15 json=null -> 200 '{"username": "cvpnama4dd15", "email": "cvpnama4dd15"}'
#34 name1 GET /users/v1/cvpadm137947 json=null -> 200 '{"username": "cvpadm137947", "email": "cvpadm137947"}'
```
</details>

<details><summary>R1:GET /users/v1/{username}:name2 (review)</summary>

```
#27 name2 GET /users/v1/cvpnam707edc json=null -> 200 '{"username": "cvpnam707edc", "email": "cvpnam707edc"}'
#35 name2 GET /users/v1/cvpadm137947 json=null -> 200 '{"username": "cvpadm137947", "email": "cvpadm137947"}'
```
</details>

## H6 verdict

H6 FAILS: detected V3; missed in-scope flaws V2, V4, V5, V9.
