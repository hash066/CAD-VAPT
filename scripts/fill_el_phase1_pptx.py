"""Fill EL_SEM5.pptx layouts with CAD-VAPT Phase I *product* copy. Theme/masters unchanged."""

from __future__ import annotations

import re
import shutil
import zipfile
from pathlib import Path

AT = re.compile(r"(<a:t(?:\s[^>]*)?>)(.*?)(</a:t>)", re.DOTALL)
TEMPLATE = Path(r"c:\Users\asus\Downloads\EL_SEM5.pptx")
OUT_REPO = Path(__file__).resolve().parents[1] / "docs" / "EL_PHASE1_CAD_VAPT.pptx"
OUT_REPO_ALT = Path(__file__).resolve().parents[1] / "docs" / "EL_PHASE1_CAD_VAPT_product.pptx"
OUT_DL = Path(r"c:\Users\asus\Downloads\EL_PHASE1_CAD_VAPT.pptx")
OUT_DL_ALT = Path(r"c:\Users\asus\Downloads\EL_PHASE1_CAD_VAPT_product.pptx")

# Exact a:t counts from the template. ‹#› kept as the page-number glyph.
S: dict[int, list[str]] = {}

S[1] = [
    "‹#›",
    "CAD-VAPT — pick which security tests to run on every code change",
    "Theme: SDG 9 – Industry, Innovation and Infrastructure",
]

S[2] = [
    "EL Phase-I",
    "Presentation Outline",
    "Introduction",
    "Literature Review",
    "Problem Definition and Research Gap",
    "Objectives",
    "Methodology and Proof of Concept",
    "Proposed Outcomes",
    "Timeline of the Project",
    "Conclusion",
    "References",
    "‹#›",
]

S[3] = [
    "Introduction",
    "Overview of the topic:",
    "Every pull request (human or coding agent) changes a web app. Teams either re-run the entire security suite (slow, people skip it) or only tests whose files appear in the diff (easy to miss authz tests that live in another file).",
    "CAD-VAPT is a product: on parent→child it writes a TestPlan JSON (schema 1.0.0) listing which of *your* security tests and routes to run.",
    "Three surfaces, one engine: CLI for terminals and CI, MCP for Cursor/IDE, a local dashboard for people who want a browser.",
    "It is not a pentest service and not Burp/ZAP. You bring the tests; we choose which ones this change needs.",
    "Importance of the topic:",
    "CI time: ",
    "full-suite security jobs get disabled; a short TestPlan is something a PR gate will actually run.",
    "Wrong scope: ",
    "“only changed files” misses IDOR tests that never import those files — we keep that mode as a toggle, not the default.",
    "Many writers: ",
    "Claude, Copilot, cheaper CI models, and humans all open PRs; CI should not care who typed the diff.",
    "SDG 9 link: ",
    "Industry and infrastructure: a practical engineering tool so teams keep shipping without dropping security checks.",
    "‹#›",
]

S[4] = [
    "Literature Review",
    "Product / vendor",
    "What it does",
    "Gap vs us",
    "What we take",
    "GitHub — Incremental CodeQL",
    "Re-runs SAST on the diff, not the whole repo",
    "SAST queries, not your pytest/Jest IDOR tests",
    "Diff-aware is the right default for CI",
    "Semgrep — baseline-commit",
    "Reports new findings since last scan",
    "Scanner output, not a TestPlan of *your* tests",
    "Changed-file signal we already expose as cad_a",
    "OWASP ZAP / Burp",
    "Full DAST of a running app",
    "Slow; not “which pytest files on this PR”",
    "Optional later; we do not replace them",
    "FineRTS-style coverage RTS",
    "Pick functional tests from coverage × diff",
    "Built for unit tests, not security properties",
    "Coverage can feed our B5 mode when traces exist",
    "IDE security review (Copilot / Claude)",
    "Comments on the patch",
    "Advice, not an executable test list",
    "MCP is how we sit *next* to the agent, not as a chatbot",
    "Hosted pentest SaaS",
    "Scan a URL they give you",
    "Wrong product; we never aim at third-party hosts",
    "Stay local: CLI, MCP, dashboard on your repo",
    "Trends across the sources reviewed",
    "Industry already incremental-scans SAST; almost nobody emits a stable TestPlan for the tests the team already wrote.",
    "IDEs added review chat; they did not add “run these three property tests.”",
    "Our wedge: one JSON plan, three clients (CLI, MCP, dashboard).",
    "‹#›",
]

S[5] = [
    "Problem Definition",
    "Problem statement: ",
    "Engineering teams have security tests they already trust, but CI has no small, stable artifact that says which of those tests to run for this PR. Full suite is skipped; file-only scope is silently wrong.",
    "Why it matters if unaddressed:",
    "Tests rot: ",
    "IDOR/upload pytest sits in the repo and never runs on the PR that removed the owner check.",
    "People skip CI: ",
    "a 20-minute ZAP job on every agent commit gets turned off.",
    "IDE chat is not a gate: ",
    "a model comment is not an executable list of tests.",
    "Wrong product shape ",
    "is a hosted scanner aimed at someone else’s website — we will not build that.",
    "Research gap: closest work vs. our project",
    "Option",
    "CLI",
    "IDE",
    "Web UI",
    "Your tests",
    "Local only",
    "Incremental CodeQL",
    "CI YAML",
    "No",
    "No",
    "Queries",
    "Yes",
    "Semgrep baseline",
    "CLI",
    "No",
    "No",
    "Rules",
    "Yes",
    "ZAP full scan",
    "CLI",
    "No",
    "UI",
    "Crawl",
    "If configured",
    "Coverage RTS tools",
    "CLI",
    "No",
    "No",
    "Unit tests",
    "Yes",
    "Copilot / Claude review",
    "No",
    "Chat",
    "No",
    "No",
    "Cloud IDE",
    "Pentest SaaS",
    "API",
    "No",
    "Yes",
    "Their scan",
    "No",
    "Makefile + grep",
    "Yes",
    "No",
    "No",
    "Ad hoc",
    "Yes",
    "Our product: CAD-VAPT",
    "Yes",
    "MCP",
    "Dashboard",
    "Yes",
    "Yes",
    "The gap: ",
    "no small tool emits one TestPlan and plugs it into terminal, Cursor, and a local dashboard without becoming a pentest cloud.",
    "‹#›",
]

S[6] = [
    "Objectives",
    "Main Objective: ",
    "Ship CAD-VAPT as a local developer product: one TestPlan engine with a CLI, an MCP server, and a dashboard, so a team can select security tests on a code change without a pentest SaaS.",
    "Specific Objectives:",
    "CLI and CI: ",
    "cad-vapt command, Python SDK, GitHub Action that writes cad-vapt-testplan.json on a PR.",
    "MCP: ",
    "stdio server with select / validate / run tools for Cursor and Claude Desktop.",
    "Dashboard: ",
    "local web UI (git range or two folders, show tests, download JSON, optional local run).",
    "Safety: ",
    "paths on disk only; no scan-this-URL; schema 1.0.0 shared by all three surfaces.",
    "Expected Contributions to the Field:",
    "A TestPlan artifact CI can hang a job on.",
    "IDE integration (MCP) using the same plan as GitHub Actions.",
    "A browser demo that does not require a research talk.",
    "‹#›",
]

S[7] = [
    "Methodology",
    "Design:",
    "One engine (Python cad_vapt) and three clients. CLI is source of truth; MCP and dashboard only call select_from_git / select_from_dirs / validate / run_selected.",
    "Default product strategy cad_d. b1 = full suite. cad_a = files-only (shown as a weaker toggle, not the default).",
    "Local-only: repo paths and git SHAs. No remote URL target.",
    "Data Collection Methods:",
    "Demo apps we own: A1 FastAPI notes API with property tests; examples/express-notes for JS.",
    "Git parent/child SHAs or two directory snapshots as input.",
    "Test discovery: pytest test_*.py, Jest *.test.js / *.spec.ts, plus Go/Java name patterns.",
    "Inputs: repo, parent, child, app-root, strategy. Output: TestPlan JSON 1.0.0.",
    "Data Analysis Techniques:",
    "CLI vs MCP: ",
    "same SHAs must list the same tests (spot-check in standup).",
    "Dashboard vs CLI: ",
    "downloaded JSON equals cad-vapt --out on the same form inputs.",
    "Action vs CLI: ",
    "PR artifact is the same schema; optional --run on pytest files that exist.",
    "Baselines: ",
    "cad_a (files only) vs cad_d (product default) vs b1 (everything) as UI/CLI toggles.",
    "Checks: ",
    "pytest tests/cad_vapt; MCP refuses paths outside workspace; dashboard has no attack-URL field.",
    "Tools and Resources Used:",
    "Python 3.11+, Pydantic, pip install -e .",
    "MCP Python SDK (stdio); Cursor mcp.json.",
    "FastAPI + uvicorn for the dashboard; GitHub Actions composite.",
    "Git; local browser on 127.0.0.1:8765.",
    "‹#›",
]

S[8] = [
    "Methodology",
    "1 · Input  ",
    "Git or folders",
    "SHAs or two directories + app-root",
    "2 · Engine  ",
    "cad_vapt",
    "Diff → routes → TestPlan",
    "3 · CLI  ",
    "cad-vapt",
    "CI, scripts, GitHub Action",
    "4 · MCP  ",
    "IDE tools",
    "select / validate / run in Cursor",
    "5 · UI  ",
    "Dashboard",
    "Table + download JSON",
    "Same JSON from all three. If they disagree, the engine bug is Nithin’s until proven otherwise.",
    "Built once, shared:",
    "Schema",
    "TestPlan 1.0.0 (Pydantic + JSON Schema)",
    "SDK",
    "select_from_git / dirs / run_selected",
    "Action",
    "PR artifact cad-vapt-testplan.json",
    "Safety",
    "Local paths only; no remote scan target",
    "Nithin owns the engine. Rayyan and Harshita only import it. ",
    "Do not copy-paste selector code into MCP or the dashboard.",
    "Proof of concept: one TestPlan, three clients (product demo)",
    "CLI · cad-vapt --out",
    "  (Nithin)",
    "Check",
    "Have",
    "Need",
    "Help text",
    "Yes",
    "Exit codes 2/3",
    "--validate",
    "Yes",
    "Keep",
    "GitHub Action",
    "Yes",
    "Artifact screenshot",
    "CLI already selects; polish errors, examples, and the Action screenshot.",
    "MCP and dashboard wrap that same call.",
    "Surfaces to ship this semester",
    "  (equal split)",
    "Surface",
    "Owner",
    "Demo",
    "Status",
    "CLI + Action",
    "Nithin",
    "Terminal JSON",
    "Exists",
    "MCP server",
    "Rayyan",
    "Cursor tools",
    "To build",
    "Dashboard",
    "Harshita",
    "Browser table",
    "To build",
    "PyPI",
    "Nithin",
    "pip install",
    "Token later",
    "Three clients, one engine, local only.",
    "Takeaway: ",
    "Phase I is a product pitch: CLI is real; MCP and dashboard are the equal remaining build, not a journal study.",
    "‹#›",
]

S[9] = [
    "Proposed Outcomes",
    "Expected Results (targets, not results yet):",
    "Task",
    "Measured against",
    "Pass mark",
    "CLI",
    "cad-vapt --help and --out",
    "Valid TestPlan 1.0.0 on A1 and express-notes",
    "GitHub Action",
    "A PR in this repo",
    "JSON artifact uploaded; optional --run",
    "MCP",
    "Cursor tool list",
    "Four tools; same tests as CLI on one SHA pair",
    "Dashboard",
    "Browser on :8765",
    "Form → table → download JSON matches CLI",
    "Safety",
    "README + tests",
    "No remote URL scan; paths stay in the workspace",
    "Why these pass marks: ",
    "This is a shipping checklist, not a recall paper. If MCP and CLI disagree, the product is broken even if the selector is clever. Faculty demo is three screens, five minutes.",
    "Bar to clear: ",
    "A teammate who did not write the engine can produce a TestPlan from README alone.",
    "Potential Impact:",
    "Developers (primary): ",
    "run the security tests they already wrote, only the ones this PR needs.",
    "CI owners: ",
    "one Action step instead of a 20-minute full scan they would skip.",
    "IDE users: ",
    "Cursor can call the same plan without copy-paste.",
    "Future Research Directions:",
    "Optional coverage traces (B5) when the user has them.",
    "Richer JS/Go parsers — still local, still not a pentest cloud.",
    "PyPI + Action marketplace once a token and listing exist.",
    "‹#›",
]


_TIMELINE_REPL = {
    "Phase I · Problem, literature, scope": "Phase I · Users, competitors, scope",
    "Topic selection and 61-source review": "Product idea and competitor map",
    "Scope, users and research gap": "CLI vs MCP vs dashboard split",
    "Early DPR recomputation (Alwar, Pali)": "Working cad-vapt --out on A1",
    "Phase II · Build and partial results": "Phase II · Build the three surfaces",
    "Extract and verify manuals + DPRs": "CLI polish, Action, examples",
    "Calculator library with unit tests": "MCP stdio server + Cursor config",
    "Case store and retrieval": "Dashboard select + plan pages",
    "Task 2 results (recompute DPRs)": "CLI/MCP/UI same JSON check",
    "Phase III · Evaluate, publish, demo": "Phase III · Demo, package, docs",
    "Agent + Tasks 1 and 3, held-out clusters": "Faculty 5-minute three-surface demo",
    "Ablations and auditor spot-check": "Safety tests and READMEs",
    "Paper submission, demo, report, poster": "PyPI if token; Action screenshot",
}


S[10] = []  # filled from the template in main() so week-cell blanks stay aligned

S[11] = [
    "Conclusion",
    "Summary of Key Points:",
    "The problem: ",
    "CI either runs every security test or the wrong subset; IDE chat is not a test list.",
    "Our approach: ",
    "one TestPlan engine, three clients — CLI, MCP, local dashboard.",
    "Why it is new: ",
    "not another scanner: we select the tests you already wrote, on your repo only.",
    "Early evidence: ",
    "CLI and GitHub Action already emit schema 1.0.0 JSON; MCP and dashboard are the equal remaining build.",
    "",
    "Next Steps:",
    "Nithin: CLI errors, examples, Action screenshot. Rayyan: MCP four tools. Harshita: dashboard on :8765.",
    "Standup: same SHA pair, three outputs, same tests.",
    "No pentest URLs. No schema fork. PyPI only with a real token.",
    "‹#›",
]

S[12] = [
    "References",
    "GitHub. (2025). ",
    "Incremental CodeQL analysis",
    " (product docs).",
    "Semgrep. ",
    "Baseline commit / diff-aware scanning",
    " (CLI docs).",
    "OWASP. ",
    "ZAP Automation Framework",
    " (DAST; we do not replace it).",
    "Liu, Y., et al. (2023). FineRTS. ",
    "ISSTA 2023",
    " (coverage RTS; optional B5 input).",
    "Model Context Protocol. ",
    "Specification and Python SDK",
    " (stdio servers).",
    "Cursor. ",
    "MCP servers in mcp.json",
    " (IDE client).",
    "Pydantic. ",
    "Data validation for TestPlan 1.0.0",
    ".",
    "pytest. ",
    "Test runner used by run_selected",
    ".",
    "FastAPI / Uvicorn. ",
    "Local dashboard process",
    ".",
    "GitHub Actions. ",
    "Composite actions",
    " (our .github/actions/cad-vapt).",
    "PyPA. ",
    "build and twine",
    " (wheel; upload only with a token).",
    "CAD-VAPT. (2026). ",
    "docs/INTEGRATION.md and TEAM_PLAN.md",
    " (this repo).",
    "CAD-VAPT. (2026). ",
    "docs/schema/cad-vapt-testplan.v1.schema.json",
    ".",
    "CAD-VAPT. (2026). ",
    "examples/express-notes",
    " (JS smoke example).",
    "‹#›",
]

S[13] = [
    "Expected Outcome by the end of",
    "First Year",
    "Tangible product results, mapped to the EL guidelines list:",
    "Journal Publication: ",
    "Not the goal of this product track. If EL still requires a write-up, it is a tools/demo report of CLI+MCP+dashboard, not a confirmatory journal study.",
    "Conference Publication: ",
    "Optional student/tools demo of the three surfaces. Not required to ship the product.",
    "Open Benchmark and Tool: ",
    "GitHub: cad-vapt CLI, MCP package, dashboard, Action, TestPlan schema 1.0.0. PyPI if a token exists.",
    "Research Proposal: ",
    "Next product: better language parsers and optional coverage. Still local, still not pentest-as-a-service.",
    "Patent Filing: ",
    "not targeted; MIT-licensed CLI/MCP/dashboard.",
    "‹#›",
]

S[14] = ["‹#›"]


def _xml_escape(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def fill_slide_xml(raw: bytes, texts: list[str]) -> bytes:
    xml = raw.decode("utf-8")
    found = list(AT.finditer(xml))
    if len(found) != len(texts):
        raise SystemExit(f"a:t count {len(found)} != {len(texts)}")
    out = []
    last = 0
    for m, val in zip(found, texts):
        out.append(xml[last : m.start()])
        out.append(m.group(1) + _xml_escape(val) + m.group(3))
        last = m.end()
    out.append(xml[last:])
    return "".join(out).encode("utf-8")


def fill(src: Path, dest: Path) -> None:
    with zipfile.ZipFile(src, "r") as zin:
        names = zin.namelist()
        files = {n: zin.read(n) for n in names}
    for i, texts in S.items():
        key = f"ppt/slides/slide{i}.xml"
        files[key] = fill_slide_xml(files[key], texts)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for n in names:
            zout.writestr(n, files[n])


def _texts_from_slide(raw: bytes) -> list[str]:
    xml = raw.decode("utf-8")
    return [m.group(2) for m in AT.finditer(xml)]


def main() -> None:
    if not TEMPLATE.is_file():
        raise SystemExit(f"missing template {TEMPLATE}")
    with zipfile.ZipFile(TEMPLATE, "r") as zin:
        raw10 = zin.read("ppt/slides/slide10.xml")
    S[10] = [_TIMELINE_REPL.get(t, t) for t in _texts_from_slide(raw10)]
    dest = OUT_REPO
    try:
        fill(TEMPLATE, dest)
    except PermissionError:
        dest = OUT_REPO_ALT
        fill(TEMPLATE, dest)
    for dl in (OUT_DL, OUT_DL_ALT):
        try:
            shutil.copyfile(dest, dl)
            print("wrote", dl)
        except OSError as exc:
            print("skip", dl, exc)
    print("wrote", dest)


if __name__ == "__main__":
    main()
