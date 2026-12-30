from pptx import Presentation
from pptx.util import Inches, Pt, Emu
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.chart.data import CategoryChartData
from pptx.enum.chart import XL_CHART_TYPE, XL_LEGEND_POSITION, XL_LABEL_POSITION
from pptx.oxml.ns import qn
from lxml import etree
import copy

OUT = r"D:\Leave\EL\VAPT\docs\RVCE_VAPT_presentation_10.pptx"
IMG = "D:/Leave/EL/VAPT/docs/_deck_img/"
MAROON, DEEP, NAVY, GOLD, GREEN, RUST, GRAY = "8C1D2C", "5E1621", "1F4E79", "C9A227", "2E7D5B", "B3541E", "6B7280"
INK, MUTED, TINT, TINT2, LINE = "1B1B1F", "444B57", "F1F3F6", "E6EAF0", "DFE3EA"
FOOT = "RV College of Engineering  |  Dept. of CSE (Cyber Security)  |  Vulnerability Assessment & Penetration Testing (CY255TBD)"
HEAD, BODY = "Cambria", "Calibri"

prs = Presentation()
prs.slide_width, prs.slide_height = Inches(10), Inches(5.625)
LAY_TITLE_ONLY, LAY_BLANK = prs.slide_layouts[5], prs.slide_layouts[6]
counter = {"n": 0}


def rgb(h):
    return RGBColor.from_string(h)


def style_run(r, size, color=INK, bold=False, font=BODY, italic=False):
    r.font.size, r.font.bold, r.font.italic, r.font.name = Pt(size), bold, italic, font
    r.font.color.rgb = rgb(color)


def set_bullet(p, on=True):
    pPr = p._p.get_or_add_pPr()
    for tag in ("a:buNone", "a:buChar", "a:buAutoNum"):
        for e in pPr.findall(qn(tag)):
            pPr.remove(e)
    if on:
        pPr.set("marL", str(Inches(0.2)))
        pPr.set("indent", str(-Inches(0.2)))
        bu = etree.SubElement(pPr, qn("a:buChar"))
        bu.set("char", "•")
    else:
        pPr.set("marL", "0")
        pPr.set("indent", "0")
        etree.SubElement(pPr, qn("a:buNone"))


def text(slide, x, y, w, h, content, size=14, color=INK, bold=False, font=BODY, align=None, anchor="top", bullets=False, space=0, name=None):
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    if name:
        tb.name = name
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    tf.vertical_anchor = {"top": MSO_ANCHOR.TOP, "middle": MSO_ANCHOR.MIDDLE}[anchor]
    items = content if isinstance(content, list) else [content]
    for i, it in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        if align == "center":
            p.alignment = PP_ALIGN.CENTER
        if space:
            p.space_after = Pt(space)
        r = p.add_run()
        r.text = it
        style_run(r, size, color, bold, font)
        set_bullet(p, bullets)
    return tb


def card(slide, x, y, w, h, fill=TINT, line=None, lw=1.25):
    s = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
    s.adjustments[0] = 0.06
    s.fill.solid()
    s.fill.fore_color.rgb = rgb(fill)
    if line:
        s.line.color.rgb = rgb(line)
        s.line.width = Pt(lw)
    else:
        s.line.fill.background()
    s.shadow.inherit = False
    s.name = "card"
    return s


def stat(slide, x, y, w, big, label, color=MAROON, big_size=38):
    text(slide, x, y, w, 0.7, big, size=big_size, color=color, bold=True, font=HEAD, name="stat value")
    text(slide, x, y + 0.75, w, 0.7, label, size=13, color=MUTED, name="stat label")


def new_slide(title, dark=False, notes=None):
    counter["n"] += 1
    if dark:
        s = prs.slides.add_slide(LAY_BLANK)
        s.background.fill.solid()
        s.background.fill.fore_color.rgb = rgb(DEEP)
    else:
        s = prs.slides.add_slide(LAY_TITLE_ONLY)
        t = s.shapes.title
        t.left, t.top, t.width, t.height = Inches(0.5), Inches(0.3), Inches(9), Inches(0.7)
        tf = t.text_frame
        tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
        tf.vertical_anchor = MSO_ANCHOR.MIDDLE
        tf.text = title
        p = tf.paragraphs[0]
        p.alignment = PP_ALIGN.LEFT
        style_run(p.runs[0], 30, DEEP, True, HEAD)
        text(s, 0.5, 5.25, 8.3, 0.25, FOOT, size=9, color=GRAY, name="footer")
        text(s, 9.1, 5.25, 0.4, 0.25, str(counter["n"]), size=9, color=GRAY, align="center", name="slide number")
    if notes:
        s.notes_slide.notes_text_frame.text = notes
    return s


def table(slide, x, y, w, colw, rows, size=12, rowh=0.5):
    shape = slide.shapes.add_table(len(rows), len(rows[0]), Inches(x), Inches(y), Inches(w), Inches(rowh * len(rows)))
    tbl = shape.table
    tblPr = tbl._tbl.tblPr
    for a in ("bandRow", "firstRow"):
        tblPr.set(a, "0")
    for i, cw in enumerate(colw):
        tbl.columns[i].width = Inches(cw)
    for ri, row in enumerate(rows):
        tbl.rows[ri].height = Inches(rowh)
        for ci, val in enumerate(row):
            c = tbl.cell(ri, ci)
            c.margin_left = c.margin_right = Inches(0.1)
            c.margin_top = c.margin_bottom = Inches(0.04)
            c.vertical_anchor = MSO_ANCHOR.MIDDLE
            c.fill.solid()
            c.fill.fore_color.rgb = rgb(DEEP if ri == 0 else ("FFFFFF" if ri % 2 else TINT))
            c.text_frame.text = val
            r = c.text_frame.paragraphs[0].runs[0]
            style_run(r, size, "FFFFFF" if ri == 0 else INK, ri == 0)
    return shape


def style_chart(chart, title, colors, maxv=None):
    chart.has_title = True
    chart.chart_title.text_frame.text = title
    r = chart.chart_title.text_frame.paragraphs[0].runs[0]
    style_run(r, 13, DEEP, True)
    chart.has_legend = True
    chart.legend.position = XL_LEGEND_POSITION.BOTTOM
    chart.legend.include_in_layout = False
    chart.legend.font.size = Pt(11)
    chart.legend.font.color.rgb = rgb(MUTED)
    plot = chart.plots[0]
    plot.gap_width = 60
    plot.has_data_labels = True
    dl = plot.data_labels
    dl.font.size = Pt(10)
    dl.font.color.rgb = rgb(INK)
    dl.position = XL_LABEL_POSITION.OUTSIDE_END
    for ser, col in zip(plot.series, colors):
        ser.format.fill.solid()
        ser.format.fill.fore_color.rgb = rgb(col)
    va, ca = chart.value_axis, chart.category_axis
    va.has_major_gridlines = True
    va.major_gridlines.format.line.color.rgb = rgb(LINE)
    va.tick_labels.font.size = Pt(10)
    va.tick_labels.font.color.rgb = rgb(MUTED)
    va.format.line.fill.background()
    ca.tick_labels.font.size = Pt(11)
    ca.tick_labels.font.color.rgb = rgb(MUTED)
    if maxv:
        va.maximum_scale = maxv
        va.minimum_scale = 0


from PIL import Image


def pic(slide, name, x, y, w, h, cap=None, capsize=9):
    """Place an image fitted inside the box (x,y,w,h) with a thin border and optional caption under it."""
    im = Image.open(IMG + name)
    ar = im.width / im.height
    pw, ph = (w, w / ar) if w / h < ar else (h * ar, h)
    px, py = x + (w - pw) / 2, y + (h - ph) / 2
    p = slide.shapes.add_picture(IMG + name, Inches(px), Inches(py), Inches(pw), Inches(ph))
    p.line.color.rgb = rgb(LINE)
    p.line.width = Pt(0.75)
    p.name = "figure " + name
    if cap:
        text(slide, x, y + h + 0.03, w, 0.3, cap, size=capsize, color=MUTED, align="center", name="caption")
    return p


def arrow(slide, x, y, w=0.22, h=0.3):
    a = slide.shapes.add_shape(MSO_SHAPE.RIGHT_ARROW, Inches(x), Inches(y), Inches(w), Inches(h))
    a.fill.solid(); a.fill.fore_color.rgb = rgb(GRAY); a.line.fill.background(); a.shadow.inherit = False
    return a


def mono_card(slide, x, y, w, h, lines, size=9):
    card(slide, x, y, w, h, fill="1E2127")
    tb = slide.shapes.add_textbox(Inches(x + 0.12), Inches(y + 0.08), Inches(w - 0.24), Inches(h - 0.16))
    tb.name = "terminal"
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    for i, (t, col) in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        r = p.add_run()
        r.text = t
        style_run(r, size, col, False, "Consolas")
    return tb


# ================= 1 Title
s = new_slide("", dark=True, notes="One sentence: AI coding agents silently remove security checks; our tool picks and runs the security tests a change needs, and now runs beside the agent in Cursor and in CI.")
text(s, 0.6, 0.4, 8.8, 0.3, "RV College of Engineering  |  Department of Computer Science & Engineering (Cyber Security)", size=12, color="E8C9CE")
text(s, 0.6, 0.72, 8.8, 0.3, "Vulnerability Assessment & Penetration Testing (CY255TBD), Semester V  |  ACY 2026-27", size=12, color="E8C9CE")
text(s, 0.6, 1.3, 8.8, 1.7, "Security Drift in AI-Generated Software: A Differential VAPT Approach", size=34, color="FFFFFF", bold=True, font=HEAD, anchor="middle", name="title")
text(s, 0.6, 3.1, 8.6, 0.8, "CAD-VAPT: change-aware security testing that runs beside the coding agent, in the IDE and in every pull request", size=17, color="F1E3E5")
text(s, 0.6, 4.2, 8.8, 0.9, ["K. M. Nitin Krishna (1RV24CY024)   N Harshita (1RV24CY033)   Rayyan Ahmed Shaikh (1RV24CY044)", "Guide: Prof. Shweta Babu Prasad"], size=13, color="FFFFFF", space=4)

# ================= 2 Problem, objectives
s = new_slide("Problem and objectives", notes="Security drift: no single change looks wrong, yet a property like 'only the owner reads a note' disappears. Functional tests keep passing.")
for i, (a, b) in enumerate([("1  Agent edits a handler", "feature works, functional tests pass"), ("2  Ownership check is dropped", "nobody notices in review"), ("3  Any user reads any note", "OWASP A01, CWE-639")]):
    x = 0.5 + i * 3.05
    card(s, x, 1.15, 2.85, 1.0, TINT if i < 2 else "F6DADD")
    text(s, x + 0.15, 1.22, 2.6, 0.35, a, size=13, color=DEEP, bold=True, font=HEAD)
    text(s, x + 0.15, 1.62, 2.6, 0.5, b, size=11)
    if i < 2:
        arrow(s, x + 2.88, 1.52, 0.14, 0.26)
stat(s, 0.5, 2.4, 2.9, "0 of 13", "authored faults found by file-import test selection on the first app", MAROON, 30)
stat(s, 3.55, 2.4, 2.9, "50%", "of an independent fault set missed by the apps' own tests (18 of 36)", NAVY, 30)
stat(s, 6.6, 2.4, 2.9, "182", "injected faults on 6 FastAPI apps, plus 54 benign controls", GREEN, 30)
card(s, 0.5, 3.75, 9, 1.35)
text(s, 0.7, 3.82, 1.6, 0.3, "Objectives", size=14, color=MAROON, bold=True, font=HEAD)
text(s, 0.7, 4.15, 8.6, 0.95, ["Build a fault benchmark and compare what tests, an access-control probe and a static audit detect", "Select only the security tests a change needs, explain why, and run them while the agent works", "Report honestly what works and what does not"], size=12, bullets=True, space=2)

# ================= 3 Syllabus + related work
s = new_slide("Course link, related work and the gap")
table(s, 0.5, 1.15, 5.3, [0.7, 2.2, 2.4], [
    ["Unit", "Syllabus topic", "In this project"],
    ["III", "Planning, executing, reporting a pentest", "Rules of engagement, severity rubric, pentest-style report"],
    ["IV", "Web vulnerabilities, OWASP Top 10", "BOLA, function-level auth, mass assignment, input probes"],
    ["IV", "Passive recon, source-code analysis", "OpenAPI recon, static authorization audit"],
    ["IV", "Binary analysis", "Not applicable (Python APIs); stated as a limit"],
    ["I, II, V", "Social engineering, Metasploit, malware", "Concepts only: no exploit code"],
], size=10, rowh=0.55)
card(s, 6.0, 1.15, 3.5, 3.3)
text(s, 6.2, 1.25, 3.1, 0.3, "Related work", size=14, color=MAROON, bold=True, font=HEAD)
text(s, 6.2, 1.62, 3.1, 2.8, ["Test selection: Ekstazi, STARTS, FineRTS, pytest-testmon use code dependencies, not an authorization signal", "Security: Hwang et al. (ASE 2012) use policy changes; Xiang et al. (2025) compare access-control behaviour", "Benchmarks: AutoMutSec, SecMutBench inject authorization faults"], size=11, bullets=True, space=5)
card(s, 0.5, 4.5, 9, 0.62, fill="FFFFFF", line=MAROON)
text(s, 0.7, 4.52, 8.6, 0.58, "Gap: no measured comparison of tests, probing and static review on independently written authorization faults, tied to a diff-driven selector that works in IDE and CI.", size=12, color=DEEP, bold=True, anchor="middle")

# ================= 4 System
s = new_slide("System: one engine, five interfaces", notes="All interfaces call the same selector and emit the same TestPlan schema 1.0.0.")
ifs = [("CLI", "cad-vapt"), ("Python library", "select_from_dirs"), ("MCP server", "Cursor / agents"), ("Dashboard", "local browser UI"), ("GitHub Action", "every pull request")]
for i, (a, b) in enumerate(ifs):
    x = 0.5 + i * 1.82
    card(s, x, 1.15, 1.7, 0.8, TINT)
    text(s, x + 0.08, 1.2, 1.54, 0.3, a, size=12, color=DEEP, bold=True, font=HEAD, align="center")
    text(s, x + 0.08, 1.55, 1.54, 0.35, b, size=10, color=MUTED, align="center")
card(s, 0.5, 2.15, 9, 0.75, fill="F6DADD")
text(s, 0.7, 2.2, 8.6, 0.3, "Selection engine: parent + child  ->  change extraction  ->  impact analysis  ->  strategy  ->  TestPlan (schema 1.0.0, validated)", size=12, color=DEEP, bold=True, anchor="middle")
text(s, 0.7, 2.55, 8.6, 0.3, "Every plan lists reasons; an empty plan states why (no_mapped_impact). Local paths only; never scans a host.", size=11, color=MUTED, align="center")
text(s, 0.5, 3.05, 4.4, 0.3, "Strategy ladder", size=14, color=MAROON, bold=True, font=HEAD)
table(s, 0.5, 3.4, 4.4, [1.3, 3.1], [
    ["ID", "Principle"],
    ["B1, B2, B3, B5, B6", "Full suite, file, route, coverage, LLM review (baselines)"],
    ["CAD-A to CAD-C", "Code diff, + route diff, + security-context impact"],
    ["CAD-D (default)", "CAD-C + history re-selector"],
], size=10, rowh=0.42)
mono_card(s, 5.1, 3.05, 4.4, 2.0, [
    ("PS> cad-vapt --strategy cad_d --parent-dir parent", "90EE90"),
    ("     --child-dir child --validate --out plan.json", "90EE90"),
    ("README-only change   -> 0 tests (B1 would run all)", "E8E8E8"),
    ("handler change       -> 7 tests, reasons listed", "E8E8E8"),
    ("--run on the changed app -> pytest exit code 1", "FF8080"),
    ("(measured on the demo notes API)", "9AA0AA"),
], size=9)

# ================= 5 Techniques + design
s = new_slide("VAPT techniques and experimental design")
groups = [("Recon", "OpenAPI attack surface, passive header and Host analysis"), ("Access control", "id x operation x object matrix: BOLA, BFLA, mass assignment, tenant leak"),
          ("Input and config", "Upload filename, cache-control, JWT config, form-flood probe"), ("Analysis and report", "Static authz audit, advisory exposure, differential retest, pentest report"),
          ("Agent era (new)", "Supply-chain and MCP-config guard; browser agent clicking in a loopback sandbox")]
for i, (a, b) in enumerate(groups):
    x = 0.5 + (i % 3) * 3.05
    y = 1.15 + (i // 3) * 1.1
    card(s, x, y, 2.9, 0.98, TINT if i < 4 else "F6DADD")
    text(s, x + 0.15, y + 0.06, 2.6, 0.3, a, size=12, color=MAROON, bold=True, font=HEAD)
    text(s, x + 0.15, y + 0.38, 2.6, 0.6, b, size=10)
text(s, 6.6, 2.2, 0.9, 0.6, "19", size=30, color=RUST, bold=True, font=HEAD)
text(s, 7.4, 2.22, 2.1, 1.1, "techniques executed; ZAP, Semgrep, nmap, OSV wired in but not run", size=10, color=MUTED)
table(s, 0.5, 3.5, 9, [3.4, 0.9, 4.7], [
    ["Fault source", "Faults", "Independence"],
    ["Tool authors (in-sample)", "50", "Same taxonomy as the probe"],
    ["Blind AI agent / project owner with AI", "60 / 36", "Same model family; not independent of the team"],
    ["Classmate outside the team", "36", "Human; blindness self-reported"],
], size=10, rowh=0.38)

# ================= 6 Results
s = new_slide("Results: what each detector catches")
cd = CategoryChartData()
cd.categories = ["Set 1 (n=60)", "Set 2 (n=36)", "Classmate (n=36)"]
cd.add_series("App tests", (36, 18, 26))
cd.add_series("Access-control probe", (32, 15, 23))
cd.add_series("Static audit", (19, 14, 13))
cd.add_series("Any of the three", (43, 27, 27))
gf = s.shapes.add_chart(XL_CHART_TYPE.COLUMN_CLUSTERED, Inches(0.5), Inches(1.1), Inches(5.6), Inches(3.95), cd)
gf.name = "detector chart"
style_chart(gf.chart, "Faults detected (count)", [NAVY, MAROON, GOLD, GREEN], 50)
card(s, 6.3, 1.15, 3.2, 1.2)
text(s, 6.45, 1.2, 2.9, 1.1, ["Tests miss a quarter to a half of independent faults", "Together the three catch about 72 to 75%"], size=11, bullets=True, space=4)
card(s, 6.3, 2.45, 3.2, 1.2)
text(s, 6.45, 2.5, 2.9, 1.1, ["7 of 9 faults nobody caught: a client-supplied query parameter trusted as filter or target", "Our probe sent none: future work"], size=11, bullets=True, space=4)
card(s, 6.3, 3.75, 3.2, 1.3, fill="FFFFFF", line=NAVY)
text(s, 6.45, 3.8, 2.9, 1.2, ["Denial-witness selection (DWS): 34/36", "Repaired DWS-2: 36/36 at the same cost as line-level selection", "Negative result, reported as such"], size=11, bullets=True, space=3)

# ================= 7 Probing, advisories, supply chain
s = new_slide("Change-aware probing and exposure checks")
cd = CategoryChartData()
cd.categories = ["A1", "A2", "A3", "A4"]
cd.add_series("Full matrix", (624, 390, 1218, 1170))
cd.add_series("Change-aware", (267, 174, 258, 411))
gf = s.shapes.add_chart(XL_CHART_TYPE.COLUMN_CLUSTERED, Inches(0.5), Inches(1.1), Inches(4.3), Inches(2.9), cd)
gf.name = "cells chart"
style_chart(gf.chart, "Matrix cells run per app", [GRAY, MAROON], 1400)
text(s, 0.5, 4.05, 4.3, 0.9, ["55 to 79% fewer requests than the full matrix", "2 of 50 authored faults lost (upload-guard code the baseline never ran)"], size=11, bullets=True, space=3)
table(s, 5.0, 1.15, 4.5, [1.8, 1.2, 1.5], [
    ["Check", "Applies?", "Result"],
    ["PyJWT key confusion (2026)", "Version yes, precondition no", "HS256 only: LOW"],
    ["Unbounded form parsing", "A1, A3, A5", "3.2 s at 200k fields; upgrade fixes"],
    ["Host header redirect", "All six", "TrustedHost fixes it"],
    ["New package in requirements", "Flagged", "REVIEW (typosquat)"],
    ["New MCP server entry", "Flagged", "ALERT (CSA note, 22 Oct 2026)"],
], size=9, rowh=0.5)
text(s, 5.0, 4.3, 4.5, 0.75, "Advisories found are May to September 2026, none from October. The MCP item is a research note, not a CVE for these packages. The advisory list is small and hand-curated.", size=10, color=MUTED)

# ================= 8 Cursor
s = new_slide("Live in Cursor: a guard beside the agent", notes="Real recording. The guard alert was fed back to the agent by the Cursor stop hook and the agent restored the check.")
pic(s, "cursor.png", 0.5, 1.1, 5.3, 2.9, "Cursor Agents window: guard follow-up reaches the agent (recorded)")
for i, (a, b) in enumerate([("1  Edit", "agent or you save; guard diffs against last known good"), ("2  Select and run", "CAD-D picks the tests, only those run"), ("3  ALERT", "passed-before test fails; stop hook sends it to the agent")]):
    y = 1.1 + i * 0.7
    card(s, 6.0, y, 3.5, 0.62)
    text(s, 6.12, y + 0.04, 3.3, 0.25, a, size=11, color=MAROON, bold=True, font=HEAD)
    text(s, 6.12, y + 0.3, 3.3, 0.3, b, size=9)
mono_card(s, 0.5, 4.38, 5.3, 0.78, [
    ("OK     16 tests ran in 12.1s: no regression", "90EE90"),
    ("ALERT  4 test(s) that passed before now FAIL", "FF8080"),
    ("  x test_alice_cannot_read_admin_note (test_idor.py)", "FF8080"),
    ("MCP tools: select, run, retest, guard check/accept, browser check", "9AA0AA"),
], size=7)
card(s, 6.0, 3.25, 3.5, 1.9, fill="FFFFFF", line=NAVY)
text(s, 6.15, 3.3, 3.2, 1.8, ["Recording: agent restored the ownership check; full suite green again", "Guard also watches requirements and MCP / hook config: new package = REVIEW, risky MCP entry = ALERT", "Limit: only as good as the project's tests; a check takes 12 to 15 s"], size=10, bullets=True, space=4)

# ================= 9 CI + browser agent + dashboard
s = new_slide("CI, browser agent and dashboard (real runs)", notes="GitHub: PR 7 run, 37 s, select then run-selected, artifact cad-vapt-testplan. Browser agent: loopback sandbox, Chrome, five flows.")
pic(s, "gh_run.png", 0.5, 1.1, 3.0, 1.45, "GitHub Actions run (PR 7): select, then run-selected")
pic(s, "gh_art.png", 0.5, 2.95, 3.0, 1.45, "Artifact cad-vapt-testplan (633 B)")
pic(s, "bob_alice.png", 3.7, 1.1, 2.9, 2.0, "Browser agent: bob opens alice's note (check removed)")
pic(s, "dashboard.png", 6.8, 1.1, 2.7, 1.7, "Local dashboard (two folders, strategy)")
table(s, 3.7, 3.4, 5.8, [1.6, 2.1, 2.1], [
    ["Run", "Clean app", "Ownership check removed"],
    ["Browser flows (Chrome, 127.0.0.1)", "5 of 5 pass (13.4 s)", "2 fail: read 200, delete 204 (16.9 s)"],
    ["GitHub Action on PR", "select + run-selected pass (37 s)", "plans so far empty (docs PRs)"],
], size=8, rowh=0.4)
text(s, 3.7, 4.75, 5.8, 0.45, "Action: read-only, fetch-depth 0, selection never fails the PR. Browser agent: sandbox copy, made-up users, off-origin requests aborted.", size=8, color=MUTED)

# ================= 10 Limits, conclusion
s = new_slide("Limits, conclusion and next steps")
card(s, 0.5, 1.15, 4.4, 2.15)
text(s, 0.7, 1.22, 4.0, 0.3, "Limits", size=14, color=MAROON, bold=True, font=HEAD)
text(s, 0.7, 1.58, 4.0, 1.7, ["Six small apps; toy scale", "Fault authors mostly same-family AI; one human set", "Scanners not run; no findings claimed", "Cursor loop seen in one live session; MCP call from chat not shown", "CI plans so far empty: no handler-changing PR yet"], size=10, bullets=True, space=2)
card(s, 5.1, 1.15, 4.4, 2.15)
text(s, 5.3, 1.22, 4.0, 0.3, "Conclusion", size=14, color=NAVY, bold=True, font=HEAD)
text(s, 5.3, 1.58, 4.0, 1.7, ["Differential selection plus guard: alerts when a passing security test breaks", "Three detectors have different blind spots", "Sound denial-based selection equals line-level selection", "Works in terminal, IDE, browser and CI"], size=10, bullets=True, space=2)
card(s, 0.5, 3.4, 9, 0.7, fill="FFFFFF", line=MAROON)
text(s, 0.7, 3.43, 8.6, 0.65, "Next: real open-source apps, more human fault authors, query-parameter probe, live scanners, a handler-changing PR in CI, then the labelled evaluation under the preregistered protocol.", size=11, color=DEEP, anchor="middle")
text(s, 0.5, 4.2, 9, 0.95, ["References: Hwang et al., ASE 2012; Xiang et al., arXiv:2505.12770; Liu et al., FineRTS, ISSTA 2023; Gligoric et al., Ekstazi, ISSTA 2015;", "Corradini et al., ICSE 2023; Pereira and Alves, AutoMutSec, SAST 2026; OWASP API Top 10 (2023), ASVS 4.0.3, WSTG; CSA research note (22 Oct 2026)."], size=9, color=MUTED, space=2)

prs.save(OUT)
print("saved", OUT, "slides:", len(prs.slides))
