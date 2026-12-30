"""Security Drift Cockpit: one local page that shows what the guard, the browser agent and the vulnerability feeds found.

    python -m cad_vapt.cockpit --app-root path\\to\\app [--port 8800]      then open http://127.0.0.1:8800

Local only: it binds to 127.0.0.1, reads the project's own files, runs the project's own tests, and drives a throw-away sandbox copy
in a browser. The only network use is the optional intel refresh (public NVD / CISA data; nothing about the project is sent).
"""
from __future__ import annotations

import argparse
import io
import json
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool

from cad_vapt import guard, intel, supply

REMEDIATION = {
    "Another user's note can be opened": "Check that the note's owner is the caller before returning it (or the caller is an admin); return 403/404 otherwise. Add a regression test.",
    "Another user's note can be deleted": "Apply the same ownership check on every write path (PUT, DELETE, file upload), not only on read.",
    "Unauthenticated access": "Require a valid token on every non-public route; return 401 without one.",
    "Stored text rendered as HTML": "Escape user-supplied text when rendering; set a Content-Security-Policy.",
}


def create_app(app_root: Path) -> FastAPI:
    app_root = Path(app_root).resolve()
    sd = guard.state_dir(app_root)
    api = FastAPI(title="CAD-VAPT Cockpit", docs_url=None, redoc_url=None)
    shots = app_root / ".cad-vapt" / "shots"
    shots.mkdir(parents=True, exist_ok=True)
    api.mount("/shots", StaticFiles(directory=str(shots)), name="shots")

    def read(name: str) -> dict:
        return guard.read_json(sd / name)

    def state() -> dict:
        st = read("status.json")
        deps = supply.parse_requirements(app_root)
        snap = intel.load()
        matches = intel.match(deps, snap)
        adv = supply.advisory_findings(app_root, deps)
        browser = read("browser.json")
        return {
            "project": str(app_root), "now": time.strftime("%H:%M:%S"),
            "guard": {k: st.get(k) for k in ("state", "changed", "summaries", "removed_lines", "selected", "newly_failing", "n_ran", "duration_s", "note", "ts", "supply", "error")},
            "browser": browser,
            "intel": {"window": snap.get("window"), "fetched_at": snap.get("fetched_at"), "cves_in_snapshot": len(snap.get("cves", [])),
                      "kev_added": len(snap.get("kev_added", [])), "deps": len(deps), "matches": matches,
                      "kev_examples": [f"{k['id']} {k['vendor']} {k['product']}" for k in snap.get("kev_added", [])[:6]]},
            "advisories": adv,
            "deps": deps,
        }

    @api.get("/", response_class=HTMLResponse)
    def index() -> str:
        return PAGE

    @api.get("/api/state")
    def api_state() -> dict:
        return state()

    @api.post("/api/guard")
    async def api_guard() -> dict:
        try:
            res = await run_in_threadpool(guard.run_check, app_root, sd, force=True)
        except Exception as exc:
            raise HTTPException(500, f"guard check failed: {exc!r}")
        return {"ok": res.ok, "state": "error" if res.error else ("ok" if res.ok else "alert")}

    @api.post("/api/accept")
    async def api_accept() -> dict:
        n = await run_in_threadpool(guard.accept_current, app_root, sd)
        return {"accepted": True, "tests": len(n)}

    @api.post("/api/browser")
    async def api_browser() -> dict:
        from cad_vapt.browse import run_browser_checks

        try:
            res = await run_in_threadpool(run_browser_checks, app_root, None, False, 0, 0.0, shots)
        except Exception as exc:
            raise HTTPException(500, f"browser check failed: {exc!r}")
        for f in res["flows"]:
            f["screenshots"] = [f"/shots/{Path(p).name}" for p in f["screenshots"]]
        res["ts"] = time.time()
        sd.mkdir(parents=True, exist_ok=True)
        guard.write_json(sd / "browser.json", res)
        return {"ok": res["ok"], "findings": len(res["findings"])}

    @api.post("/api/intel/refresh")
    async def api_refresh() -> dict:
        snap = await run_in_threadpool(intel.refresh, "2026-10-01", "2026-10-31", intel.SNAPSHOT, lambda *_: None)
        return {"cves": len(snap["cves"]), "kev": len(snap["kev_added"])}

    @api.get("/report.pdf")
    def report_pdf() -> Response:
        try:
            import reportlab  # noqa: F401
        except ImportError:
            raise HTTPException(501, "PDF report needs reportlab: pip install 'cad-vapt[cockpit]'")
        return Response(build_pdf(state()), media_type="application/pdf", headers={"Content-Disposition": "attachment; filename=cad-vapt-report.pdf"})

    return api


def build_pdf(st: dict) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Title"], textColor=colors.HexColor("#5E1621"), fontSize=20)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], textColor=colors.HexColor("#5E1621"))
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9.5, leading=13)
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=16 * mm, title="CAD-VAPT report")
    el = [Paragraph("Security drift report", h1),
          Paragraph(f"Project: {st['project']}<br/>Generated: {time.strftime('%Y-%m-%d %H:%M')}. Local assessment of our own application; no external host was contacted by the tests.", body), Spacer(1, 6)]
    g, b, i = st["guard"], st["browser"], st["intel"]
    el += [Paragraph("1. Regression guard", h2)]
    if g.get("state"):
        el.append(Paragraph(f"State: <b>{str(g['state']).upper()}</b>. Files changed since last known good: {', '.join(g.get('changed') or []) or 'none'}. "
                            f"Security tests run: {g.get('n_ran') or 0}. Newly failing: {len(g.get('newly_failing') or [])}.", body))
        for t in g.get("newly_failing") or []:
            el.append(Paragraph(f"&bull; {t}", body))
    else:
        el.append(Paragraph("No guard run recorded yet.", body))
    el += [Paragraph("2. Browser agent (loopback sandbox, made-up users)", h2)]
    if b.get("flows"):
        rows = [["Flow", "Result", "Finding"]]
        for f in b["flows"]:
            rows.append([f["flow"], "PASS" if f["ok"] else ("INCOMPLETE" if f["ok"] is None else "FAIL"), Paragraph((f.get("finding") or {}).get("title", ""), body)])
        t = Table(rows, colWidths=[45 * mm, 25 * mm, 100 * mm])
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#5E1621")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                               ("GRID", (0, 0), (-1, -1), 0.3, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("FONTSIZE", (0, 0), (-1, -1), 9)]))
        el += [t, Spacer(1, 6)]
        for f in b.get("findings") or []:
            el.append(Paragraph(f"<b>{f['title']}</b> [{f.get('owasp', '')} {f.get('cwe', '')}]: {f['detail']}<br/><i>Remediation:</i> {REMEDIATION.get(f['title'], 'Fix the control and add a regression test.')}", body))
            el.append(Spacer(1, 4))
    else:
        el.append(Paragraph("Browser agent not run yet.", body))
    el += [Paragraph("3. Dependencies and recent vulnerability data", h2),
           Paragraph(f"{i['deps']} dependencies read. Snapshot window {i['window']}: {i['cves_in_snapshot']} CVEs for watched packages and {i['kev_added']} CISA KEV additions "
                     f"(NVD CVE API 2.0 and CISA KEV; fetched {i['fetched_at']}). A match means the pinned version is inside NVD's affected range; it does not prove the code path is reachable.", body)]
    for m in i["matches"] + st["advisories"]:
        el.append(Paragraph(f"&bull; <b>{m['severity'].upper()}</b> {m['title']}. {m['detail'][:300]}", body))
    if not i["matches"] and not st["advisories"]:
        el.append(Paragraph("No pinned dependency matched a snapshot CVE or curated advisory.", body))
    for f in g.get("supply") or []:
        el.append(Paragraph(f"&bull; <b>{f['severity'].upper()}</b> {f['title']}", body))
    el += [Paragraph("4. Limits", h2),
           Paragraph("Checks only what the project's own tests and five scripted browser flows cover. Severity labels are our own policy, not CVSS for the app. "
                     "No test means no alert. Not a penetration test of a production system.", body)]
    doc.build(el)
    return buf.getvalue()


PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CAD-VAPT Cockpit</title>
<style>
:root{--bg:#0f1115;--card:#171a21;--line:#262b36;--ink:#e8eaf0;--mut:#9aa3b2;--ok:#37c28a;--bad:#ff5d6c;--warn:#f0b429;--acc:#c9a227;--blue:#5aa9ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 Segoe UI,system-ui,sans-serif}
header{display:flex;align-items:center;gap:16px;padding:14px 24px;border-bottom:1px solid var(--line);position:sticky;top:0;background:#0f1115ee;backdrop-filter:blur(6px);z-index:5}
h1{font-size:18px;margin:0}h1 span{color:var(--acc)}.proj{color:var(--mut);font-size:12px;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.badge{padding:6px 14px;border-radius:999px;font-weight:700;letter-spacing:.5px}.ok{background:#0f3a2b;color:var(--ok)}.alert{background:#4a1820;color:var(--bad)}.idle{background:#262b36;color:var(--mut)}
button{background:#232838;color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:8px 14px;cursor:pointer;font:inherit}button:hover{border-color:var(--acc)}button.p{background:var(--acc);color:#1a1a1a;border-color:var(--acc);font-weight:700}button:disabled{opacity:.5}
main{display:grid;grid-template-columns:repeat(12,1fr);gap:16px;padding:20px 24px;max-width:1500px;margin:auto}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px}.c4{grid-column:span 4}.c6{grid-column:span 6}.c8{grid-column:span 8}.c12{grid-column:span 12}
@media(max-width:1000px){.c4,.c6,.c8{grid-column:span 12}}
h2{font-size:12px;letter-spacing:1px;text-transform:uppercase;color:var(--mut);margin:0 0 10px}
.big{font-size:34px;font-weight:700}.row{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}.mut{color:var(--mut)}.small{font-size:12px}
.pill{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;font-weight:700;margin-right:6px}
.critical,.high{background:#4a1820;color:var(--bad)}.medium{background:#4a3a10;color:var(--warn)}.low,.review,.info{background:#1d2a3d;color:var(--blue)}
.fail{color:var(--bad)}.pass{color:var(--ok)}.inc{color:var(--warn)}
.flow{border:1px solid var(--line);border-radius:10px;padding:10px;margin-bottom:8px}.flow b{display:inline-block;min-width:150px}
.shots{display:flex;gap:8px;margin-top:8px;overflow-x:auto}.shots img{height:120px;border-radius:6px;border:1px solid var(--line);cursor:zoom-in}
.item{padding:8px 0;border-bottom:1px solid var(--line)}.item:last-child{border:0}code{background:#0b0d11;padding:1px 6px;border-radius:5px;font-size:12px}
.chain{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.node{background:#232838;border:1px solid var(--line);border-radius:10px;padding:8px 12px;font-size:12px}.node.bad{border-color:var(--bad);background:#3a1a20}.arr{color:var(--mut)}
#toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);background:#232838;border:1px solid var(--acc);padding:10px 18px;border-radius:10px;display:none}
a{color:var(--blue)}
</style></head><body>
<header><h1>CAD-VAPT <span>Cockpit</span></h1><div class="proj" id="proj"></div><span class="badge idle" id="badge">no run yet</span>
<button onclick="act('/api/guard','Guard check')">Run guard check</button><button class="p" onclick="act('/api/browser','Browser agent')">Run browser agent</button>
<button onclick="act('/api/accept','Accepted as last good')">Accept current</button><a href="/report.pdf"><button>Download PDF report</button></a></header>
<main>
<section class="card c4"><h2>Change since last known good</h2><div id="change" class="small mut">loading…</div></section>
<section class="card c4"><h2>Security tests chosen and run</h2><div id="tests" class="small mut">loading…</div></section>
<section class="card c4"><h2>Evidence chain (confirmed findings only)</h2><div id="chain" class="small mut">loading…</div></section>
<section class="card c8"><h2>Browser agent: five scripted flows in a loopback sandbox</h2><div id="flows" class="small mut">not run yet</div></section>
<section class="card c4"><h2>October 2026 vulnerability data</h2><div id="intel" class="small mut">loading…</div></section>
<section class="card c12"><h2>Supply chain and agent configuration</h2><div id="supply" class="small mut">loading…</div></section>
</main><div id="toast"></div>
<script>
const $=id=>document.getElementById(id);const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const pill=s=>`<span class="pill ${esc(s)}">${esc(s).toUpperCase()}</span>`;
function toast(t){const e=$('toast');e.textContent=t;e.style.display='block';setTimeout(()=>e.style.display='none',2800)}
async function act(url,label){document.querySelectorAll('button').forEach(b=>b.disabled=true);toast(label+' running…');
 try{const r=await fetch(url,{method:'POST'});const j=await r.json();toast(label+' done');}catch(e){toast('failed: '+e)}
 document.querySelectorAll('button').forEach(b=>b.disabled=false);load()}
async function load(){const s=await (await fetch('/api/state')).json();$('proj').textContent=s.project;
 const g=s.guard||{},b=s.browser||{};const gs=g.state;const bad=(g.newly_failing||[]).length||(b.findings||[]).length||(g.supply||[]).some(f=>['critical','high','medium'].includes(f.severity));
 const bd=$('badge');if(!gs&&!b.flows){bd.className='badge idle';bd.textContent='no run yet'}else if(bad||gs==='alert'){bd.className='badge alert';bd.textContent='ALERT'}else{bd.className='badge ok';bd.textContent='OK'}
 const ch=g.changed||[];$('change').innerHTML=ch.length?ch.map(f=>`<div class="item"><code>${esc(f)}</code> <span class="mut">+${(g.summaries||{})[f]?.[0]??0} −${(g.summaries||{})[f]?.[1]??0}</span></div>`).join('')+(g.removed_lines||[]).map(l=>`<div class="item fail small">removed: ${esc(l)}</div>`).join(''):`<span class="mut">${esc(g.note||'no change recorded')}</span>`;
 $('tests').innerHTML=g.n_ran?`<div class="row"><span class="big">${g.n_ran}</span><span class="mut">tests ran in ${(g.duration_s||0).toFixed?(g.duration_s||0).toFixed(1):g.duration_s}s from ${(g.selected||[]).length} selected files</span></div>`+((g.newly_failing||[]).length?`<div class="fail" style="margin-top:8px"><b>${g.newly_failing.length} passed before, now FAIL</b></div>`+g.newly_failing.map(t=>`<div class="item fail small">✗ ${esc(t.split('::').pop())}</div>`).join(''):'<div class="pass" style="margin-top:8px">no regression</div>'):`<span class="mut">${esc(g.note||'no run recorded')}</span>`;
 const fl=(b.flows||[]);const fnd=b.findings||[];
 $('chain').innerHTML=fnd.length?`<div class="chain">`+fnd.map(f=>`<div class="node bad">${esc(f.title)}<div class="mut">${esc(f.owasp)} ${esc(f.cwe)}</div></div>`).join('<span class="arr">→</span>')+`</div><div class="small mut" style="margin-top:8px">Built only from findings the browser actually observed.</div>`:(fl.length?'<span class="pass">no confirmed finding</span>':'<span class="mut">run the browser agent</span>');
 $('flows').innerHTML=fl.length?fl.map(f=>`<div class="flow"><b>${esc(f.flow)}</b> <span class="${f.ok?'pass':f.ok===null?'inc':'fail'}">${f.ok?'PASS':f.ok===null?'INCOMPLETE':'FAIL'}</span><div class="small mut">${(f.steps||[]).map(esc).join(' → ')}</div>${f.finding?`<div class="fail small" style="margin-top:6px">${esc(f.finding.title)}: ${esc(f.finding.detail)} [${esc(f.finding.owasp)} ${esc(f.finding.cwe)}]</div>`:''}<div class="shots">${(f.screenshots||[]).map(p=>`<a href="${p}" target="_blank"><img src="${p}"></a>`).join('')}</div></div>`).join('')+`<div class="small mut">${b.duration_s}s, ${(b.blocked_requests||[]).length} request(s) blocked outside the sandbox</div>`:'<span class="mut">not run yet</span>';
 const i=s.intel;const ms=i.matches||[];
 $('intel').innerHTML=`<div class="row"><span class="big">${i.cves_in_snapshot}</span><span class="mut">CVEs for watched packages (${(i.window||[]).join(' to ')})</span></div><div class="small mut">CISA KEV additions in window: <b>${i.kev_added}</b>. ${i.deps} dependencies read from this project.</div>`+
  (ms.length?ms.map(m=>`<div class="item">${pill(m.severity)}${esc(m.title)}<div class="small mut">${esc(m.detail)}</div><a class="small" href="${esc(m.sources[0].url)}" target="_blank">${esc(m.sources[0].url)}</a></div>`).join(''):`<div class="item pass">None of the pinned versions is in an affected range of a snapshot CVE.</div>`)+
  `<div class="small mut" style="margin-top:8px">Source: NVD CVE API 2.0 and CISA KEV, fetched ${esc(i.fetched_at||'never')}. Version match ≠ reachable code.</div>`;
 const sup=(g.supply||[]).concat(s.advisories||[]);
 $('supply').innerHTML=sup.length?sup.map(f=>`<div class="item">${pill(f.severity)}<b>${esc(f.title)}</b><div class="small mut">${esc(f.detail)}</div>${(f.sources||[])[0]?`<a class="small" href="${esc(f.sources[0].url)}" target="_blank">source</a>`:''}</div>`).join(''):'<span class="mut">no dependency or agent-config change flagged</span>'}
load();setInterval(load,4000);
</script></body></html>"""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Security Drift Cockpit (local page)")
    ap.add_argument("--app-root", type=Path, default=Path.cwd())
    ap.add_argument("--port", type=int, default=8800)
    ap.add_argument("--host", default="127.0.0.1")
    a = ap.parse_args(argv)
    import uvicorn

    uvicorn.run(create_app(a.app_root), host=a.host, port=a.port, log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
