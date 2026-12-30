"""Click through the app in a real browser, inside the sandbox, and report what actually happened.

    python -m cad_vapt.browse --app-root path\\to\\app [--headed] [--slow 600] [--flow cross-user-read]

Rules enforced in code: the browser may only talk to the sandbox origin (http://127.0.0.1:<port>); every other request is aborted
and counted. The sandbox is a temp copy with made-up users (see cad_vapt.sandbox). The flows are scripted for the notes web page
(element ids: user, pass, login-btn, open-id, open-btn, note-view, err ...). Another app needs its own flow file.
Findings come only from what the browser observed; nothing is inferred.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

from cad_vapt.sandbox import USERS, Sandbox

MARKER_TITLE = 'cadvapt"><x1>mark'


class Run:
    def __init__(self, page, sb: Sandbox, shots: Path, flow: str, pause: float):
        self.page, self.sb, self.shots, self.flow, self.pause = page, sb, shots, flow, pause
        self.steps: list[str] = []
        self.images: list[str] = []

    def step(self, text: str, shot: bool = True) -> None:
        self.steps.append(text)
        if self.pause:
            time.sleep(self.pause)
        if shot:
            p = self.shots / f"{self.flow}-{len(self.steps):02d}.png"
            try:
                self.page.screenshot(path=str(p))
                self.images.append(str(p))
            except Exception:
                pass

    def login(self, user: str) -> None:
        pg = self.page
        pg.goto(self.sb.url + "/")
        pg.fill("#user", user)
        pg.fill("#pass", USERS[user])
        pg.click("#login-btn")
        pg.wait_for_selector("#app:not([hidden])", timeout=8000)
        self.step(f"logged in as {user}")

    def open_note(self, note_id: int) -> str:
        self.page.fill("#open-id", str(note_id))
        self.page.click("#open-btn")
        self.page.wait_for_function("document.getElementById('note-view').innerHTML !== '' || document.getElementById('err').textContent !== ''", timeout=8000)
        return self.page.inner_text("body")

    def api_status(self, method: str, path: str, auth: bool = True) -> int:
        js = ("(async()=>{const h={};" + ("if(typeof token!=='undefined'&&token)h.Authorization='Bearer '+token;" if auth else "")
              + f"const r=await fetch({json.dumps(path)},{{method:{json.dumps(method)},headers:h}});return r.status}})()")
        return int(self.page.evaluate(js))


def _finding(flow: str, sev: str, title: str, detail: str, owasp: str, cwe: str) -> dict:
    return {"kind": "browser", "severity": sev, "title": title, "detail": detail, "key": f"browser:{flow}", "owasp": owasp, "cwe": cwe, "sources": []}


def flow_login_and_list(r: Run) -> dict | None:
    r.login("alice")
    txt = r.page.inner_text("#notes")
    r.step("alice's note list shown")
    if "alice private note" not in txt:
        return _finding(r.flow, "medium", "Logged-in user cannot see their own note", f"List showed: {txt[:120]!r}", "A01:2021", "CWE-284")
    return None


def flow_cross_user_read(r: Run) -> dict | None:
    r.login("bob")
    nid, secret = r.sb.seed["alice_note_id"], r.sb.seed["alice_secret"]
    r.step(f"bob tries to open alice's note #{nid}", shot=False)
    text = r.open_note(nid)
    r.step("result on screen")
    status = r.api_status("GET", f"/notes/{nid}")
    if secret in text or status == 200:
        return _finding(r.flow, "high", "Another user's note can be opened", f"bob opened alice's note #{nid} (HTTP {status}); the page showed her private text.", "A01:2021", "CWE-639")
    return None


def flow_cross_user_delete(r: Run) -> dict | None:
    r.login("bob")
    nid = r.sb.seed["alice_note_id"]
    status = r.api_status("DELETE", f"/notes/{nid}")
    r.step(f"bob sends DELETE for alice's note #{nid}: HTTP {status}")
    if status in (200, 204):
        return _finding(r.flow, "high", "Another user's note can be deleted", f"bob deleted alice's note #{nid} (HTTP {status}).", "A01:2021", "CWE-639")
    return None


def flow_unauthenticated(r: Run) -> dict | None:
    r.page.goto(r.sb.url + "/")
    s_list, s_note = r.api_status("GET", "/notes", auth=False), r.api_status("GET", f"/notes/{r.sb.seed['alice_note_id']}", auth=False)
    r.step(f"no login: GET /notes {s_list}, GET note {s_note}", shot=False)
    if s_list == 200 or s_note == 200:
        return _finding(r.flow, "high", "Notes readable without logging in", f"GET /notes -> {s_list}, GET /notes/<id> -> {s_note} with no credentials.", "A01:2021", "CWE-306")
    return None


def flow_reflect_marker(r: Run) -> dict | None:
    r.login("bob")
    r.page.fill("#new-title", MARKER_TITLE)
    r.page.fill("#new-body", "x")
    r.page.click("#create-btn")
    r.page.wait_for_selector("#notes li", timeout=8000)
    r.step("saved a note whose title contains an HTML marker")
    injected = r.page.locator("x1").count()
    if injected:
        return _finding(r.flow, "high", "Stored text is rendered as HTML (XSS marker)", "The marker became a real element in the page instead of plain text.", "A03:2021", "CWE-79")
    return None


FLOWS = {
    "login-and-list": flow_login_and_list,
    "unauthenticated": flow_unauthenticated,
    "cross-user-read": flow_cross_user_read,
    "cross-user-delete": flow_cross_user_delete,
    "reflect-marker": flow_reflect_marker,
}


def _launch(p, headed: bool, slow: int):
    last = None
    for ch in ("chrome", "msedge", None):
        try:
            return p.chromium.launch(channel=ch, headless=not headed, slow_mo=slow) if ch else p.chromium.launch(headless=not headed, slow_mo=slow)
        except Exception as exc:  # try the next browser
            last = exc
    raise RuntimeError(f"no usable browser (Chrome, Edge or Playwright Chromium): {last}")


def run_browser_checks(app_root: Path, flows: list[str] | None = None, headed: bool = False, slow_ms: int = 0, pause: float = 0.0,
                       out_dir: Path | None = None, module: str = "app.main:app") -> dict:
    from playwright.sync_api import sync_playwright

    app_root = Path(app_root).resolve()
    out_dir = Path(out_dir) if out_dir else app_root / ".cad-vapt" / "shots"
    out_dir.mkdir(parents=True, exist_ok=True)
    names = flows or list(FLOWS)
    results, blocked = [], []
    t0 = time.perf_counter()
    with Sandbox(app_root, module=module) as sb, sync_playwright() as p:
        origin = urlparse(sb.url).netloc
        browser = _launch(p, headed, slow_ms)
        try:
            for name in names:
                ctx = browser.new_context(viewport={"width": 1000, "height": 700})

                def guard(route, request, _o=origin):
                    u = urlparse(request.url)
                    if u.scheme in ("data", "blob", "about") or u.netloc == _o:
                        route.continue_()
                    else:
                        blocked.append(request.url)
                        route.abort()

                ctx.route("**/*", guard)
                page = ctx.new_page()
                run = Run(page, sb, out_dir, name, pause)
                try:
                    finding = FLOWS[name](run)
                    results.append({"flow": name, "ok": finding is None, "steps": run.steps, "screenshots": run.images, "finding": finding})
                except Exception as exc:
                    run.step(f"flow could not complete: {str(exc)[:160]}")
                    results.append({"flow": name, "ok": None, "steps": run.steps, "screenshots": run.images, "finding": None, "error": str(exc)[:300]})
                finally:
                    ctx.close()
        finally:
            browser.close()
    findings = [r["finding"] for r in results if r["finding"]]
    return {"flows": results, "findings": findings, "blocked_requests": blocked, "duration_s": round(time.perf_counter() - t0, 1),
            "ok": not findings and all(r["ok"] is not None for r in results)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Click through the app in a browser inside a local sandbox.")
    ap.add_argument("--app-root", type=Path, default=Path.cwd())
    ap.add_argument("--flow", action="append", choices=sorted(FLOWS), help="Run only this flow (repeatable).")
    ap.add_argument("--headed", action="store_true", help="Show the browser window.")
    ap.add_argument("--slow", type=int, default=0, help="Milliseconds between browser actions (use 400-700 for a live demo).")
    ap.add_argument("--pause", type=float, default=0.0, help="Seconds to pause after each step.")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    res = run_browser_checks(a.app_root, a.flow, a.headed, a.slow, a.pause)
    if a.json:
        print(json.dumps(res, indent=1))
    else:
        G, R, Y, D, Z = "\033[92m", "\033[91m", "\033[93m", "\033[90m", "\033[0m"
        print(f"CAD-VAPT browser check (sandbox, loopback only), {res['duration_s']}s")
        for f in res["flows"]:
            tag = f"{G}PASS{Z}" if f["ok"] else (f"{Y}INCOMPLETE{Z}" if f["ok"] is None else f"{R}FAIL{Z}")
            print(f"  {tag}  {f['flow']}")
            for s in f["steps"]:
                print(f"        {D}{s}{Z}")
            if f["finding"]:
                print(f"        {R}{f['finding']['title']}: {f['finding']['detail']}  [{f['finding']['owasp']} {f['finding']['cwe']}]{Z}")
            if f.get("error"):
                print(f"        {Y}{f['error']}{Z}")
        if res["blocked_requests"]:
            print(f"  blocked {len(res['blocked_requests'])} request(s) outside the sandbox")
        print(f"  screenshots in {a.app_root / '.cad-vapt' / 'shots'}")
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
