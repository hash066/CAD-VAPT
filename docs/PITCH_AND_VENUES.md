# How to explain CAD-VAPT: what, why, who, what is new, where to publish

Everything below is limited to what the repository supports. Where something is a hypothesis or unchecked, it says so.

## 1. The one-minute version (say this first)
"Coding agents now edit our code all day. The dangerous edits are quiet ones: an agent asked to 'unblock the mobile team' deletes an ownership check and everything still runs. Your tests only catch that if someone runs the right test. CAD-VAPT sits next to the agent, keeps a last known good copy of the project, and after every change runs the security tests that change needs, clicks through the app in a sandboxed browser as two different users, and checks the agent's own config files. If a protection that worked before stops working, the agent is told in its own chat and has to fix it."

## 2. Why this matters (the argument, with the evidence we actually have)
1. **The failure is silent.** Demo: removing one ownership check made 4 security tests fail and, in the browser, user bob opened and deleted alice's note (HTTP 200 and 204). Nothing crashed.
2. **Tests alone are not enough.** On 40 independently written faults (4 apps), the apps' own tests caught 25, an access-control probe 25, a static audit 13; all three together 29 (`paper/paper_v3.md`). 11 faults were missed by all three. So one detector gives false comfort.
3. **Cheap scoping can hide the guard.** The simplest selection rule (run tests that import the changed file) selected no test on the IDOR case, because the tests import the app factory, not the handler. That is the CAD-A miss, the one fully reproducible result in the project.
4. **Agent tooling is itself an attack path (October 2026).** A Cloud Security Alliance note dated 2026-10-22 describes MCP configuration as a code-execution path (Copilot for Visual Studio and SSMS, CVE-2026-103572; opencode fixed in 1.18.33). The guard flags a new or changed MCP server, hook or task entry with risky launch patterns. It does not execute anything.

## 3. What to show, in this order, and what each step proves
| Show | It proves | Say this limit |
|---|---|---|
| Guard baseline and OK on a harmless change | It does not cry wolf | One small app |
| Risky request, ALERT, agent gets the message | The loop closes inside the agent | Alert comes about 20 s after the save |
| Browser click-through (bob opens alice's note) | Independent behavioural proof, visible to a non-expert | Only five scripted flows |
| Fix, then everything green | It is a gate, not noise | |
| Fake MCP entry and new package | The October-style supply-chain angle | Small curated advisory list, not a database |
| The "what nobody catches" slide (11 of 40) | Honesty about limits | This is what makes reviewers trust the rest |

## 4. Who might use it (hypotheses, not validated)
No customer interviews or pilots exist, so treat this as a hypothesis list, not market evidence.
- **Small teams using AI coding agents on Python/FastAPI services** with some security tests but no security engineer on every pull request.
- **Platform or DevSecOps teams** that want a gate on agent-generated changes (the GitHub Action and MCP server already exist).
- **Training and assessment settings**: course labs and capture-the-flag style exercises where students' code is checked against access-control properties.
- **Security tool vendors** are a possible acquirer or integrator of the idea; we have not checked what existing products already do, so do not claim a gap versus any named product.
Do not say "people will buy it". Say "this is the kind of team it is built for, and we have not yet tested that with real users."

## 5. What is new, honestly
| Claim | Strength | How to phrase it |
|---|---|---|
| Empirical comparison of tests vs probe vs static audit on independently authored faults, with overlaps | Real data, small apps, AI-authored faults | "Measured on 6 small apps; exploratory" |
| Negative result: denial-witness selection (DWS) saved test functions but missed 2 of 36 valid faults; the repair (DWS-2) hit 36/36 at the cost of line-level selection | Honest and useful, **not a winning algorithm** | "We tried to beat line-level selection, it was unsound, here is why" |
| Differential access-control matrix and change-aware probe | Prior art exists (Burp AuthMatrix, ACtests, others in `docs/novelty_prior_art.md`) | "Not new; we measured it" |
| Agent-loop guard: last-known-good comparison, hook feedback, MCP tools, config-change audit, browser sandbox | Integration; we did **not** search for prior art on agent-hook guards | "A working system; novelty of the combination is unchecked" |
**Do not pitch DWS as the algorithm that wins.** If asked "what is the novel algorithm", answer: the contribution is the evidence and the negative result about selecting security tests, plus the integrated guard; the one algorithmic idea we tried (DWS) failed in a way we can explain.

## 6. Where to submit (check every date yourself)
| Venue | Fit | Status in repo |
|---|---|---|
| **SECUTE 2027** (workshop at ICST 2027), tool and data paper, 5 pages | Best first target: tool + data + honest negative result | Deadline read as 1 Feb 2027 AoE on 2026-11-21; re-verify. Draft: `paper/secute2027_tool_paper.md`; guard version: `paper/paper_guard_tool.md` |
| ICST tools track, AIware-style venues, IEEE student conferences | Plausible alternatives named in `paper/SUBMISSION.md` | Dates not checked |
| Empirical SE journal (the "Q2" goal) | Needs real open-source apps, human-written faults, dual labelling | Not met today (`docs/PUBLISH_PLAN.md` Track Q) |
| S&P, USENIX Security, CCS, NDSS | Wrong fit: no new attack or defence | Do not target |
Quartile depends on the ranking list and year. Do not promise a teacher a venue or a quartile; promise the workshop submission and the plan for a journal version.

## 7. What is still missing for a stronger paper
Real open-source apps (`docs/OSS_APP_CANDIDATES.md`), human-written faults, a second labeller, user study of the guard, repeated timing runs, and a prior-art search for agent-hook security guards.
