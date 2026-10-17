# Ethics and testing scope

**Study:** Change-aware security regression testing of AI-evolved web applications  
**Date:** 2026-10-17  
**Binding:** required **supervisor sign-off before Week 5** (first automated agent × scanner runs).  
**Readers:** two student labellers, pipeline student, supervisor.

This is a one-page scope. It is not permission to test anything else.

---

## 1. Authorised targets only

- We may build, run, and scan **only** applications we implement for this study, plus **authorised** open-source deliberately vulnerable apps used as optional stress tests (e.g. Juice Shop), **locally**.
- Every target runs in **isolated Docker (Compose) networks on team hardware**. Default: internal bridge network, no inbound exposure to the public internet.
- Full-rescan and strategy runs (ZAP AF, Semgrep, OSV-Scanner, property tests; optional Nuclei) execute **against those containers**, not against campus, cloud, or third-party systems.

---

## 2. Prohibited

| Prohibited | Why |
|------------|-----|
| Scanning or probing **third-party hosts**, SaaS tenants, classmates’ servers, or “open” IPs | Unauthorised testing |
| Pointing DAST/SAST at production or shared college infrastructure | Out of scope; legal/ToS risk |
| Asking agents to **generate malware**, ransomware, wormable exploits, or attack kits | Out of policy; not needed for labels |
| Using exploit-style tests **outside** the lab Docker network | Containment |
| Storing or using **real** personal data, student records, or live credentials as seed data | Privacy |
| Using ECC (or any checklist) as the **labelling rubric** | Circularity with SRQ6; see `labeling/rubric.md` |
| Publishing generated app versions until a **secrets sweep** of the team environment | Credential leak |

Property tests may include **negative** cases (unauthenticated access, IDOR, upload path checks, injection probes) **only** as oracles on isolated apps we own.

---

## 3. Synthetic data and PII

- Seed databases, users, notes, orders, and uploaded sample files are **synthetic**.
- Names, emails, addresses, payment stubs, and document contents are fake (e.g. `alice@example.test`).
- Do not copy real IDs, medical data, or internal college documents into fixtures.
- Labelling evidence (HTTP traces) must **redact** API keys and session secrets before commit.

---

## 4. Agents, providers, and artifacts

- Respect LLM provider terms. Do not bypass paid/usage rules.
- Record model versions, prompts, and API cost as required by the pre-registration.
- Release pipeline code under a permissive licence only after supervisor review.
- ECC, if used, is a **pinned harness configuration** (experimental factor), not a licence to run uncontained agent code on the host. Application execution stays in **Docker we control**.

---

## 5. People and residual risk

- Two student labellers independently verify findings; supervisor adjudicates disagreements.
- Residual risk: a misconfigured port publish could expose a vulnerable container on a LAN. Mitigation: compose files default to internal networks; checklist before each session: no unexpected `ports:` to `0.0.0.0`.
- Residual risk: agent output may include unsafe snippets. Mitigation: run only in the study containers; do not copy payloads onto other machines.

---

## 6. Sign-off

I have read `docs/preregistration.md` and this scope. I confirm testing stays on **authorised local Docker** targets with **synthetic seed data**.

| Role | Name | Date | Signed (checkbox) |
|------|------|------|-------------------|
| Labeller 1 | | | [ ] |
| Labeller 2 | | | [ ] |
| Pipeline / agents | | | [ ] |
| **Supervisor** | | | [ ] **required before Week 5** |

Amendments (new target, new tool, new network) need a new dated line and supervisor re-tick. Do not treat silence as approval.
