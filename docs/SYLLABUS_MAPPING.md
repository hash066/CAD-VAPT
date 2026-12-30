# Syllabus mapping: CY255TBD Vulnerability Assessment and Penetration Testing (RVCE) vs this project

Purpose: show which syllabus topics the project already touches, where each topic is covered in the four reference books, and what small, safe additions would strengthen the course submission. Everything proposed here runs against the repository's own apps, in-process or on loopback (127.0.0.1). Nothing targets a third-party host.

## How to read the page references

- Gray Hat Hacking (Third Edition, per its running page heads). The syllabus chapter numbers and pencilled page numbers (about 3 to 646) match this book's chapter numbers and printed pages. In the PDF file, printed page + 28 = PDF page. Citations below read "PDF page (printed page)".
- Penetration Testing: A Hands-On Introduction to Hacking (Georgia Weidman, No Starch Press, 2014). Citations use the book's printed page numbers from its contents list. In the PDF file, PDF page = printed page + 30.
- Kali Linux Penetration Testing Bible (Gus Khawaja, Wiley, 2021). Citations are PDF page numbers from the PDF bookmarks. This is the file named "UNIT 3 Linux Penetration Testing Bible".
- Penetration Testing For Dummies (Robert Shimonski, Wiley, 2020). Citations are PDF page numbers from the PDF bookmarks.
- I read the contents lists, bookmark trees and the opening pages of the cited chapters. I did not read every chapter in full; where I say a book has no chapter on a topic, that is based on those contents lists and bookmarks.
- Abbreviations: GH = Gray Hat Hacking, WG = Weidman, KB = Khawaja, FD = For Dummies.

## What the project does today (one paragraph)

Security regression testing on small FastAPI apps (A1 to A6). It derives operations from each app's OpenAPI document and runs an access-control matrix probe (identity x operation x object id), plus mass-assignment, tenant-leak, cache-header, upload-filename and delete-before-deny probes (`pipeline/authz_matrix.py`). It compares parent and child versions to flag denied-to-allowed changes, runs only the cells a diff reaches (`pipeline/authz_change_aware.py`), selects tests by diff and by line trace, and measures all of it against injected faults (security mutation testing, 10 operator classes). Property tests in `apps/*/tests/property` act as oracles. Semgrep, OSV-Scanner, ZAP and nmap are wired into `--retest` but were skipped because the binaries are not installed; a skip is not a clean scan. Existing support files include `docs/ethics-scope.md`, `pipeline/vapt_report.py`, `docs/sample_vapt_report_a1.md`, `pipeline/retest.py` and `docs/VAPT_TECHNIQUES.md`. Not done and not claimed: external scanning, exploit development, credential attacks, payload fuzzing, SQL injection exploitation, JWT signature attacks.

---

## 1. Per-unit tables

### Unit I (student marks: Chap 1, Chap 4)

| Syllabus topic | Where covered | What the project already does | Could be ADDED safely | Out of scope and why |
|---|---|---|---|---|
| Why understand the adversary | GH Ch 1, PDF 31 (printed 3). FD Ch 1 "role pen testers play", PDF 21, and Ch 2 "hacker agenda" (white, grey, black hat, script kiddie to elite), PDF 49-51. WG Ch 0 primer, printed 1-7 (PDF 31-36). | The mutation operators are a small adversary model: each injected fault is a way a defender's control gets removed. `docs/ethics-scope.md` fixes who may be tested. | A one-page adversary and threat model per app (assets, entry points, trust levels, actors) in the report. KB Ch 9 has a short threat-modeling section (PDF 277-278) to follow. Docs only. | Profiling real attackers or groups: not testable on the repo's apps. |
| Recognizing the gray areas in security | GH Ch 1, PDF 36 (printed 8). GH Ch 2 (legal system), PDF 51, is adjacent but not in the syllabus text. FD Ch 2 grey hat, PDF 51. | `docs/ethics-scope.md` and the loopback-only rule in `docs/VAPT_TECHNIQUES.md`. | Short "authorization and scope statement" section in the generated report: what was tested, on whose apps, loopback only, with the rules of engagement. | Legal advice. Cite the book only. |
| VA and PT (difference, stages) | GH Ch 9, PDF 185 (printed 157). WG Ch 0, printed 2-6 (pre-engagement, information gathering, threat modeling, exploitation, post-exploitation, reporting). FD Ch 2 "overview look at pen testing", PDF 37; FD Ch 9-10, PDF 131 and 143. KB Ch 7 starts with a vulnerability assessment workflow, PDF 188. | The matrix probe is vulnerability assessment (find and report). The mutation harness plays the role of a known-vulnerable target. Nothing performs exploitation, by design. | A table in the report: which project step is VA and which PT stage is deliberately not done. | Post-exploitation, pivoting (KB Ch 12, PDF 331): conceptual only. |
| Tools | WG Ch 1-3 and 5-7: lab, Kali, scripting, information gathering, finding vulnerabilities, capturing traffic (printed 9-177). KB Ch 1-4 (terminal, scripting, scanning, information gathering), PDF 27-130; KB Ch 9 Burp Suite, PDF 258. FD Ch 3 "gathering your tools" (Nessus, Wireshark, Kali), PDF 53-66. | Semgrep, OSV-Scanner, ZAP, nmap and Nessus are wired into `--retest` but skipped here. The tool plan YAMLs are checked for loopback URLs. | A "tool inventory" table in the report: tool, purpose, VA/PT stage, status (ran or skipped, with reason). Install one binary (Semgrep or OSV-Scanner) in a venv and run it on the repo's own code so one tool has real output. | Running scanners on any outside host. |
| Social engineering: how it works, conducting one, common attacks, face-to-face preparation, defending | GH Ch 4, PDF 105-120 (printed 77-92): how an attack works 105, conducting 107, common attacks 109, face-to-face preparation 117, defending 119. WG Ch 11, printed 243-256. KB Ch 5, PDF 131-148 (spear phishing, payloads and listeners, USB device attack). FD has "awareness and social engineering" under recommendations, PDF 193 (Ch 12). | Nothing. The project is about application logic. | Defending only: a short defence checklist paragraph in the report (awareness training, verification calls, least privilege on admin routes), citing GH p. 119 and FD p. 193. The BFLA probe (low-privilege user hitting admin routes) is the application-side analogue of a phished low-level account. | Conducting any social engineering, phishing kits, credential harvesting, USB payload attacks. Conceptual only. |

### Unit II (student marks: Chap 5, Chap 6, Chap 8)

| Syllabus topic | Where covered | What the project already does | Could be ADDED safely | Out of scope and why |
|---|---|---|---|---|
| Physical penetration attacks (why, conducting, common ways in, defending) | GH Ch 5, PDF 121-136 (printed 93-108): why important 122, conducting 122, common ways into a building 125, defending 136. No dedicated chapter in WG, KB or FD (I saw none in their contents lists). | Nothing, and nothing applies to an API. | A conceptual paragraph in the report: map "physical control" to the deployment layer (who can reach the host, secrets in the repo, debug flags). A static check for secrets and debug flags is idea 7 below. | Any physical intrusion, lock or badge content. Conceptual only. |
| Insider attacks (conducting, defending) | GH Ch 6, PDF 137-152 (printed 109-124): why simulate 137, conducting 138, defending 151. | Closest real analogue: an authenticated but low-privilege user abusing the app. The matrix probe tests exactly this (BOLA, BFLA, tenant leak, mass assignment, delete-before-deny). | Label the probe classes as "insider (authenticated) abuse" in the report and add a second ordinary seeded identity so cross-user cases are explicit. Add an audit-log presence check (does a denied or destructive action leave a log line) as the defensive control. | Stealing data or hiding actions on real systems. |
| Metasploit: getting it, console, client-side exploits, Meterpreter, automating and scripting | GH Ch 8, PDF 169-184 (printed 141-156): big picture and getting it 169, console 170, client-side 175, Meterpreter 177, automating and scripting 183. WG Ch 4, printed 87-111 (framework basics). KB Ch 7 touches Metasploit shells, PDF 220. | Nothing. Nessus is never started by the tool; it only writes a hand-off file. | None. A one-paragraph explanation in the report of where Metasploit fits (exploitation stage) and why the project stops at assessment. | Using Metasploit or Meterpreter against anything. Conceptual only. |

### Unit III (student marks: Chap 9, Chap 11, Chap 15)

| Syllabus topic | Where covered | What the project already does | Could be ADDED safely | Out of scope and why |
|---|---|---|---|---|
| Planning a pen test | GH Ch 9, PDF 185 (printed 157). WG Ch 0 pre-engagement, printed 2-4. FD Ch 9 "preparing for the pen test": initial meeting, permission, change control, requirements, plan, backout plan, PDF 131-142. | `docs/ethics-scope.md`, `docs/preregistration.md`, `docs/A4_HOLD_OUT_FREEZE.json` (a frozen plan before evaluation). | A planning template: scope, in-scope apps, identities, rules of engagement, stop conditions, backout (restore the seeded DB). Reuse the freeze idea as the "agreed test plan". | None. |
| Structuring the agreement | GH Ch 9, PDF 189 (printed 161). WG Ch 0, printed 3-4 (contract, nondisclosure clause). FD Ch 9 "gaining permission", PDF 134. | Not applicable to own apps; the ethics file is the stand-in. | An "authorization letter" template with placeholders, as a documentation example only. | Legal drafting. |
| Execution | GH Ch 9, PDF 190 (printed 162). FD Ch 10 "conducting a penetration test": attack stages, documenting every move, retesting, PDF 143-160. | The probe run itself; per-fault results in `data/runs/*`. | An execution log: each probe run with timestamp, app version, commit, outcome. Much of this is already in the run JSON; a summary table is enough. | None. |
| Information sharing | GH Ch 9, PDF 192 (printed 164). FD Ch 10 documentation and risk register, PDF 150-152. | The CSV and JSON outputs and the dashboard. | A short "who gets what" note (executive summary vs developer detail) in the report. | None. |
| Reporting | GH Ch 9, PDF 196 (printed 168). KB Ch 14, PDF 371-377: report overview, severity scoring with CVSS v3.1, cover page, history log, summary, vulnerabilities section. FD Ch 11 reporting, PDF 163-172 (executive summary, tools and methods, detailed findings, recommendations, appendices); FD Ch 12 recommendations, PDF 175-194; FD Ch 13 retesting, PDF 195-205. | `pipeline/vapt_report.py` and `docs/sample_vapt_report_a1.md`. `pipeline/retest.py` covers the retesting step (FD Ch 13). A parallel effort is building a pentest report generator. | Make sure the report generator follows the FD/KB section order, uses a severity field, and maps each finding to OWASP and CWE (ideas 1, 2, 3). Do not build a second generator. | None. |
| Basic Linux exploits: stack operations, buffer overflows, local overflow exploits, exploit development process | GH Ch 11, PDF 229-252 (printed 201-224): stack operations 229, buffer overflows 231, local exploits 237, process 245. WG Ch 16, printed 361. KB Ch 15 assembly and reverse engineering, PDF 379-394; KB Ch 16 buffer/stack overflow, PDF 395-414. | Nothing. The apps are Python. A memory-safe language removes this class. | Conceptual box in the report: why the seeded apps cannot have stack overflows, and which memory-safety checks (compiler flags, language choice) matter for native code. | Writing or running overflow exploits and shellcode. |
| Windows exploits: compiling and debugging, writing exploits, SEH, memory protections | GH Ch 15, PDF 325-368 (printed 297-340): compiling and debugging 325, writing exploits 332, SEH 344, memory protections 346. WG Ch 17 (stack overflow in Windows, printed 379) and Ch 18 (SEH overwrites, printed 401). KB Ch 11 covers Windows privilege escalation, PDF 299; no Windows exploit-development chapter. FD has no such chapter. | Nothing. | Conceptual table: protection (DEP, ASLR, SafeSEH, stack cookies) vs what it prevents, drawn from the books. | Windows exploit code. |

### Unit IV (student marks: Chap 17, Chap 20)

| Syllabus topic | Where covered | What the project already does | Could be ADDED safely | Out of scope and why |
|---|---|---|---|---|
| Overview of top web application vulnerabilities | GH Ch 17, PDF 389 (printed 361); the book uses the OWASP Top 10 of 2010. KB Ch 8, PDF 225-255, ends with an OWASP Top 10 section at PDF 254. WG Ch 14 web application testing, printed 313-338. KB Ch 9 has a manual web testing checklist, PDF 273-275. | The probe classes map to OWASP API Top 10 (2023) and ASVS in `docs/VAPT_TECHNIQUES.md`. | A single mapping table: every mutation operator and probe class to OWASP Top 10 (2021), OWASP API Top 10 (2023) and CWE. This is idea 1 and is the cheapest high-value item. | Testing apps outside the repo. |
| Injection vulnerabilities (command, SQL, LDAP) | GH Ch 17, PDF 389-390 (printed 361-362). KB Ch 8: SQL injection PDF 234, command injection PDF 243, file inclusion PDF 243. | `apps/*/tests/property/test_injection.py` checks that probe strings do not cross tenants. No exploitation. | SQL injection as a regression check (idea 5) and a static rule for string-built SQL (idea 6). | Data extraction, SQLMap-style automation, stacked-query payloads. |
| Cross-site scripting | GH Ch 17, PDF 390 and 401 (printed 362 and 373). KB Ch 8: reflected, stored, header-based XSS, PDF 229-233. | The apps return JSON, so classic reflected XSS does not apply, but the same bug class appears as wrong content types and missing hardening headers. | Content-type and reflection check (idea 4). | Delivering scripts to a browser, cookie theft. |
| The rest of the OWASP Top Ten | GH Ch 17, PDF 390 (printed 362): lists the other eight 2010 items (authentication and session, direct object references, CSRF, misconfiguration, crypto storage, URL access, transport protection, redirects). KB Ch 8: CSRF PDF 246, file upload PDF 249. | Covered in practice: direct object references (BOLA), URL and function access (BFLA), misconfiguration (cache headers), file upload. Not covered: crypto storage, transport protection, redirects, CSRF (not relevant to bearer-token APIs; say so). | Note per item: covered, not applicable (with reason) or not covered. See idea 1. | None. |
| SQL injection | GH Ch 17, PDF 390-400 (printed 362-372), including how to find and prevent it. KB Ch 8, PDF 234-242. | See injection row. | Parameterized-query regression check (idea 5). | Exploitation walk-throughs. |
| Vulnerability analysis: passive analysis | GH Ch 20, PDF 441-444 (printed 413-416): ethical reverse engineering 441, why 442. No separate chapter on passive analysis of web responses in the other books; KB Ch 4 (information gathering, PDF 115) is the nearest. | OpenAPI-derived attack surface enumeration is passive analysis of the API contract. | Passive response and OpenAPI review (idea 4). | None. |
| Source code analysis | GH Ch 20, PDF 444-454 (printed 416-426). KB Ch 9 secure development lifecycle, development phase, PDF 278-280. | `pipeline/security_context.py` (static diff analysis for auth and upload changes). Semgrep is wired but skipped. A parallel effort is building a static source-code authorization audit. | Extra rules outside authorization: string-built SQL, `eval`/`exec`, hard-coded secrets, debug mode on, weak hashing (idea 6). Run one tool for real (Semgrep in a venv). | None. |
| Binary analysis | GH Ch 20, PDF 455-472 (printed 427-444); GH Ch 21 IDA Pro, PDF 473 (printed 445) and Ch 22 (advanced reverse engineering) are beyond the marked chapters. KB Ch 15 reverse engineering example, PDF 387-394. | Nothing; the apps ship as source. | A conceptual note, plus OSV-Scanner on requirements as the nearest "compiled component" check (software composition). | Disassembly or crack work on third-party binaries. |

### Unit V (student marks: Chap 23, Chap 28)

| Syllabus topic | Where covered | What the project already does | Could be ADDED safely | Out of scope and why |
|---|---|---|---|---|
| Why client-side vulnerabilities are interesting | GH Ch 23, PDF 523 (printed 495). WG Ch 10 client-side exploitation, printed 215-242. | The apps are server-side APIs. | Security headers and content-type checks as the server's contribution to client-side safety (idea 4). | Browser exploitation. |
| Internet Explorer security concepts; history and trends | GH Ch 23, PDF 525 and 527 (printed 497 and 499). Dated (IE); no counterpart in the other three books. | Nothing. | Conceptual: map the IE concepts (zones, protected mode) to what modern browsers expose through headers (CSP, SameSite, nosniff). | None. |
| Finding browser vulnerabilities | GH Ch 23, PDF 534-548 (printed 506-520). | Nothing. | None beyond idea 4. | Browser fuzzing and exploit work. |
| Heap spray | GH Ch 23, PDF 549 (printed 521). | Nothing. | None. | Heap spray and exploit code. Conceptual only. |
| Protecting yourself from client-side exploits | GH Ch 23, PDF 550 (printed 522). FD Ch 12, client-side hardening, PDF 184. | Cache-control probe is a small example of a protective header. | CSP, X-Content-Type-Options, X-Frame-Options and cookie-flag checks (idea 4). | None. |
| Malware analysis: collecting malware | GH Ch 28, PDF 663 (printed 635). FD Ch 7 "destroy (malware)", PDF 107-116. | Nothing. | None. | Collecting or handling malware samples. |
| Honeynet technology trends | GH Ch 28, PDF 665 (printed 637). | Nothing. | A canary-record idea is possible (a seeded decoy object whose access is logged), but it is optional and last in priority. | Deploying a real honeypot exposed to a network. |
| Catching malware; initial analysis | GH Ch 28, PDF 672 and 674 (printed 644 and 646). | Nothing. | None. | Running or analysing samples. |

---

## 2. Ranked add-on ideas (small, loopback, own apps only)

| Rank | Idea | Syllabus units served | Effort | Notes |
|---|---|---|---|---|
| 1 | OWASP Top 10 (2021) and API Top 10 (2023) plus CWE mapping of every mutation operator and probe class, with an explicit "not applicable or not covered" column for the rest | IV, report | 2 to 3 hours, docs plus one data file | Cheapest, most visible. Feeds the report generator. |
| 2 | Pentest plan, rules-of-engagement and authorization templates, and a methodology section (VA vs PT stages, what is skipped and why) | I, III | 3 to 4 hours, docs | Reuse `ethics-scope.md` and the A4 freeze. Do not write a second report generator: the parallel pentest report generator already covers report output, so only supply the plan and RoE text it can include. |
| 3 | Severity rating for each finding class (CVSS v3.1 style or likelihood x impact) stored with the fault taxonomy | III, IV | 3 to 4 hours | Based on KB Ch 14 (PDF 372). Plug the score into the report generator rather than duplicating it. Partly overlaps with the parallel report effort, so coordinate. |
| 4 | Passive response and OpenAPI review: security headers (nosniff, frame, CSP), cookie flags, CORS, version banners, verbose errors, content type on JSON and upload downloads, probe-marker reflection in error bodies, undeclared security schemes or unauthenticated operations in the OpenAPI document | IV, V | 4 to 6 hours | In-process TestClient, same style as `authz_matrix.py`. Covers the XSS and content-type syllabus items for JSON APIs. |
| 5 | SQL injection as a regression check using the apps' own safe probes: quote and tautology strings in search and filter parameters, assert no 500, no change in row count, no cross-tenant rows; plus a check that the SQL layer uses bound parameters | IV | 3 to 5 hours | Extends the existing `test_injection.py`. No data extraction payloads. |
| 6 | Static source-code review rules beyond authorization: string-built SQL, `eval`/`exec`, hard-coded secrets, debug flags, weak hashing, unsafe file path joins. Optionally run Semgrep for real in a venv | IV | 6 to 8 hours | The parallel static authorization audit already covers authorization rules. Add only non-authorization rules and share the finding format. |
| 7 | Static source-code authorization audit (routes without auth dependency, missing ownership checks) | IV | already being built | Parallel effort. Only decide how its findings map to idea 1 and idea 3. |
| 8 | Authentication and session hygiene probe: expired token, tampered token, token of a deleted user, brute-force lockout presence, on own apps | IV | 3 to 4 hours | Closes the "authentication and session management" Top 10 gap. Stay on server behaviour; no signature-forging toolkit. |
| 9 | Per-app threat model (assets, entry points, trust levels, data flow) and an "insider vs outsider" labelling of probe classes | I, II, IV | 2 to 3 hours, docs | KB Ch 9 (PDF 277-278) and GH Ch 6 (PDF 137). |
| 10 | Tool inventory with real status plus a fix-verification (retest) table: finding, fix commit, retest result | I, III | 2 to 3 hours | `pipeline/retest.py` exists; FD Ch 13 (PDF 195-205) is the model. |

Suggested order if time is short: 1, then 4, then 5. Ideas 2 and 3 should be agreed with whoever is building the report generator first, to avoid two competing formats.

---

## 3. Do not add (conceptual only in the report)

- Exploit development of any kind: buffer overflow, stack or heap exploitation, shellcode, SEH overwrites, heap spray (GH Ch 11, 15, 23; WG Ch 16-19; KB Ch 15-16). Describe the idea and the defences in the report; ship no code.
- Metasploit or Meterpreter use against any target, including loopback. The syllabus asks what they are, not that the project drives them.
- Social engineering content: phishing kits, pretext scripts, credential harvesting pages, USB payloads (GH Ch 4; KB Ch 5). Describe defences only.
- Physical attack content: bypassing locks, badges, tailgating how-to (GH Ch 5). Conceptual only.
- Malware collection, hosting, execution or analysis, and honeypots exposed to a network (GH Ch 28; FD Ch 7).
- Password cracking, brute-forcing against anything not owned, JWT signature attacks, scanning of third-party hosts.

Reason: none of these improve a security regression study on the repo's own apps, several carry real harm or legal risk, and the course can be satisfied by explaining them with citations. The report should say plainly that these topics are covered by reading and explanation, not by tooling.

## 4. Notes on the books

- GH is the only book that follows all five syllabus units; it is the primary reference and the syllabus chapter marks come from it. Its OWASP list is the 2010 edition, so the OWASP mapping in idea 1 should cite the current list and say how the old items map.
- WG supplies hands-on context for Units II, III and V (Metasploit, social engineering, exploit development).
- KB gives the best material for Unit III reporting (CVSS) and Unit IV web testing.
- FD gives the best material for Unit III planning, reporting, recommendations and retesting.
