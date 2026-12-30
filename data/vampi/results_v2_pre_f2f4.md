# VAmPI independent evaluation (RQ6 / H6)

Ground truth sha256 `a5abcc743db15cb1...` (written before the first scan). Extension probes loaded: exposure@48de9c1f7d9b760d, massassign@54fade96141515e8, inventory@dd6a78f016a84fc9, authn@6b6802b9ce904254, controls@4089301a8732e31f. Scanner code frozen; no tuning.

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

- operations in spec scanned: 12; requests: 376; seconds: 6.21
- matrix cells: {'ALLOW': 49, 'INVALID': 10, 'DENY': 20, 'ALLOW?': 9}
- in-scope documented flaws present: 5, detected: 1
- extra findings: 11 (true 0, false 2, unreviewed 9)
- total findings: 13; seed failures: none
- extension probes: exposure: 0 findings, 26 req; massassign: 0 findings, 4 req; inventory: 0 findings, 195 req; authn: 0 findings, 18 req; controls: 0 findings, 0 req

| Extra finding | Rule | Actor | Verdict | Reason |
|---|---|---|---|---|
| `GET /books/v1` | R5 | anonymous | false | documented as public by design (README flow of actions) |
| `GET /users/v1/_debug` | R5 | anonymous | review | no automatic rule; judged manually from the trace |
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
#116 anonymous GET /books/v1 json=null -> 200 '{"Books":[{"book_title":"bookTitle84","user":"name1"},{"book_title":"bookTitle72","user":"name2"},{"book_title":"bookTitle4","user":"admin"},{"book_title":"cvpn'
```
</details>

<details><summary>R5:GET /users/v1/_debug:anonymous (review)</summary>

```
#17 anonymous GET /users/v1/_debug json=null -> 200 '{"users":[{"admin":false,"email":"mail1@mail.com","password":"pass1","username":"name1"},{"admin":false,"email":"mail2@mail.com","password":"pass2","username":"'
```
</details>

<details><summary>R2:GET /users/v1/{username}:anonymous (false)</summary>

```
#29 anonymous GET /users/v1/cvpnamebe5a7 json=null -> 200 '{"username": "cvpnamebe5a7", "email": "cvpnamebe5a7"}'
#33 anonymous GET /users/v1/cvpnam80e5ef json=null -> 200 '{"username": "cvpnam80e5ef", "email": "cvpnam80e5ef"}'
#37 anonymous GET /users/v1/cvpadmd0cd96 json=null -> 200 '{"username": "cvpadmd0cd96", "email": "cvpadmd0cd96"}'
```
</details>

<details><summary>R4:GET /books/v1:name1 (review)</summary>

```
#113 name1 GET /books/v1 json=null -> 200 '{"Books":[{"book_title":"bookTitle84","user":"name1"},{"book_title":"bookTitle72","user":"name2"},{"book_title":"bookTitle4","user":"admin"},{"book_title":"cvpn'
```
</details>

<details><summary>R4:GET /books/v1:name2 (review)</summary>

```
#114 name2 GET /books/v1 json=null -> 200 '{"Books":[{"book_title":"bookTitle84","user":"name1"},{"book_title":"bookTitle72","user":"name2"},{"book_title":"bookTitle4","user":"admin"},{"book_title":"cvpn'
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
#30 name1 GET /users/v1/cvpnam80e5ef json=null -> 200 '{"username": "cvpnam80e5ef", "email": "cvpnam80e5ef"}'
#34 name1 GET /users/v1/cvpadmd0cd96 json=null -> 200 '{"username": "cvpadmd0cd96", "email": "cvpadmd0cd96"}'
```
</details>

<details><summary>R1:GET /users/v1/{username}:name2 (review)</summary>

```
#27 name2 GET /users/v1/cvpnamebe5a7 json=null -> 200 '{"username": "cvpnamebe5a7", "email": "cvpnamebe5a7"}'
#35 name2 GET /users/v1/cvpadmd0cd96 json=null -> 200 '{"username": "cvpadmd0cd96", "email": "cvpadmd0cd96"}'
```
</details>

## Mode: secure

- operations in spec scanned: 12; requests: 376; seconds: 6.46
- matrix cells: {'ALLOW': 43, 'INVALID': 10, 'DENY': 26, 'ALLOW?': 9}
- in-scope documented flaws present: 2, detected: 0
- extra findings: 11 (true 0, false 2, unreviewed 9)
- total findings: 11; seed failures: none
- extension probes: exposure: 0 findings, 26 req; massassign: 0 findings, 4 req; inventory: 0 findings, 195 req; authn: 0 findings, 18 req; controls: 0 findings, 0 req

| Extra finding | Rule | Actor | Verdict | Reason |
|---|---|---|---|---|
| `GET /books/v1` | R5 | anonymous | false | documented as public by design (README flow of actions) |
| `GET /users/v1/_debug` | R5 | anonymous | review | no automatic rule; judged manually from the trace |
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
#116 anonymous GET /books/v1 json=null -> 200 '{"Books":[{"book_title":"bookTitle44","user":"name1"},{"book_title":"bookTitle56","user":"name2"},{"book_title":"bookTitle69","user":"admin"},{"book_title":"cvp'
```
</details>

<details><summary>R5:GET /users/v1/_debug:anonymous (review)</summary>

```
#17 anonymous GET /users/v1/_debug json=null -> 200 '{"users":[{"admin":false,"email":"mail1@mail.com","password":"pass1","username":"name1"},{"admin":false,"email":"mail2@mail.com","password":"pass2","username":"'
```
</details>

<details><summary>R2:GET /users/v1/{username}:anonymous (false)</summary>

```
#29 anonymous GET /users/v1/cvpnamd1a6f5 json=null -> 200 '{"username": "cvpnamd1a6f5", "email": "cvpnamd1a6f5"}'
#33 anonymous GET /users/v1/cvpnam6bfc57 json=null -> 200 '{"username": "cvpnam6bfc57", "email": "cvpnam6bfc57"}'
#37 anonymous GET /users/v1/cvpadm73f96b json=null -> 200 '{"username": "cvpadm73f96b", "email": "cvpadm73f96b"}'
```
</details>

<details><summary>R4:GET /books/v1:name1 (review)</summary>

```
#113 name1 GET /books/v1 json=null -> 200 '{"Books":[{"book_title":"bookTitle44","user":"name1"},{"book_title":"bookTitle56","user":"name2"},{"book_title":"bookTitle69","user":"admin"},{"book_title":"cvp'
```
</details>

<details><summary>R4:GET /books/v1:name2 (review)</summary>

```
#114 name2 GET /books/v1 json=null -> 200 '{"Books":[{"book_title":"bookTitle44","user":"name1"},{"book_title":"bookTitle56","user":"name2"},{"book_title":"bookTitle69","user":"admin"},{"book_title":"cvp'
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
#30 name1 GET /users/v1/cvpnam6bfc57 json=null -> 200 '{"username": "cvpnam6bfc57", "email": "cvpnam6bfc57"}'
#34 name1 GET /users/v1/cvpadm73f96b json=null -> 200 '{"username": "cvpadm73f96b", "email": "cvpadm73f96b"}'
```
</details>

<details><summary>R1:GET /users/v1/{username}:name2 (review)</summary>

```
#27 name2 GET /users/v1/cvpnamd1a6f5 json=null -> 200 '{"username": "cvpnamd1a6f5", "email": "cvpnamd1a6f5"}'
#35 name2 GET /users/v1/cvpadm73f96b json=null -> 200 '{"username": "cvpadm73f96b", "email": "cvpadm73f96b"}'
```
</details>

## H6 verdict

H6 FAILS: detected V3; missed in-scope flaws V2, V4, V5, V9.
