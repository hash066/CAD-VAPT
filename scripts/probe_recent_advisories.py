"""In-process checks motivated by 2026 advisories for the stack our apps use (repo apps only, no network).

Usage: python scripts/probe_recent_advisories.py a1 a2 a3 a4 a5 a6
For each app (in a subprocess, because every app is a package named `app`):
  host-header : GET every parameterless operation (and its trailing-slash variant) with a foreign Host header and
                report whether the foreign host is reflected in a redirect Location or the body.
  form-flood  : POST an application/x-www-form-urlencoded body with N small fields, unauthenticated, to every
                operation whose OpenAPI body is multipart/form-data, N in (500, 2000, 20000); record the status
                and elapsed time. Bounded and in-process: this checks whether a limit exists, it does not stress anything.
  jwt-config  : static scan of app code for jwt.decode calls: are algorithms pinned, is PyJWK or a JWKS client used.
Writes data/runs/recent_advisories_<app>.json and data/runs/recent_advisories.md
"""
import json, os, re, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APPS = {"a1": "apps/a1-notes-api", "a2": "apps/a2-tasks-api", "a3": "apps/a3-docs-api", "a4": "apps/a4-heldout-api",
        "a5": "apps/a5-library-api", "a6": "apps/a6-helpdesk-api"}
EVIL = "evil.example"
FLOODS = (500, 2000, 20000)


def child(app_dir: str, app_id: str, out: str):
    sys.path.insert(0, str(ROOT))
    from pipeline import authz_matrix as am

    app_dir_p = Path(app_dir).resolve()
    os.chdir(app_dir_p)
    sys.path.insert(0, str(app_dir_p))
    os.environ.pop("DATABASE_PATH", None)
    h = am._Harness(app_id)
    client = h.new()
    ops = am._operations(client.get("/openapi.json").json())
    res = {"app": app_id, "host": [], "flood": [], "jwt": []}
    paths = {"/health"} | {o["path"] for o in ops if o["method"] == "GET" and not o["params"]}
    for p in sorted(paths):
        for variant in (p, p.rstrip("/") + "/"):
            r = h.new().get(variant, headers={"Host": EVIL}, follow_redirects=False)
            loc = r.headers.get("location", "")
            res["host"].append({"path": variant, "status": r.status_code, "location": loc[:120],
                                "reflected": EVIL in loc or EVIL in r.text})
    for o in ops:
        if o["kind"] != "multipart":
            continue
        ids = tuple([1] * len(o["params"]))
        url = am._fill(o["path"], ids)
        for n in FLOODS:
            body = "&".join(f"f{i}=v" for i in range(n))
            c = h.new()
            t0 = time.perf_counter()
            r = c.request(o["method"], url, content=body, headers={"Content-Type": "application/x-www-form-urlencoded"})
            res["flood"].append({"op": f"{o['method']} {o['path']}", "fields": n, "status": r.status_code,
                                 "seconds": round(time.perf_counter() - t0, 3)})
    for f in sorted(app_dir_p.joinpath("app").rglob("*.py")):
        txt = f.read_text(encoding="utf-8")
        for m in re.finditer(r"jwt\.decode\(([^)]*)\)", txt):
            call = m.group(1)
            res["jwt"].append({"file": f.relative_to(app_dir_p).as_posix(), "algorithms_pinned": "algorithms=" in call,
                               "alg_list": re.findall(r"algorithms=(\[[^\]]*\])", call)})
        if re.search(r"PyJWK|PyJWKClient|jwks", txt, re.I):
            res["jwt"].append({"file": f.relative_to(app_dir_p).as_posix(), "uses_jwk": True})
    Path(out).write_text(json.dumps(res), encoding="utf-8")


def main():
    results = {}
    for app_id in sys.argv[1:]:
        out = ROOT / f"data/runs/recent_advisories_{app_id}.json"
        env = {**os.environ, "PYTHONPATH": str(ROOT), "CAD_VAPT_NO_WINDOWS": "1"}
        r = subprocess.run([sys.executable, "-W", "ignore", __file__, "_child", str(ROOT / APPS[app_id]), app_id, str(out)],
                           env=env, capture_output=True, text=True)
        if r.returncode != 0:
            print(app_id, "failed:", r.stderr[-300:])
            continue
        results[app_id] = json.loads(out.read_text(encoding="utf-8"))
    lines = ["# Recent-advisory checks (in-process, repo apps only)", "",
             "| app | host header reflected | form-flood ops | status / seconds at 500 / 2000 / 20000 fields | jwt.decode algorithms pinned | JWK/JWKS used |",
             "|---|---|---|---|---|---|"]
    for app_id, d in results.items():
        refl = sum(x["reflected"] for x in d["host"])
        ops = sorted({x["op"] for x in d["flood"]})
        flood = "; ".join(f"{op}: " + " / ".join(f"{x['status']} {x['seconds']}s" for x in d["flood"] if x["op"] == op) for op in ops) or "none (no multipart operation)"
        dec = [x for x in d["jwt"] if "algorithms_pinned" in x]
        pinned = f"{sum(x['algorithms_pinned'] for x in dec)}/{len(dec)}"
        jwk = any(x.get("uses_jwk") for x in d["jwt"])
        lines.append(f"| {app_id} | {refl} of {len(d['host'])} requests | {len(ops)} | {flood} | {pinned} | {'yes' if jwk else 'no'} |")
    lines += ["", "Host-header probe: any request whose redirect Location or body contains the foreign host counts as reflected.",
              "Form-flood probe: the status shows whether the app (or framework) rejects an oversized or over-fielded urlencoded body before auth; 401/403/422 after a very slow response means the body was parsed first."]
    (ROOT / "data/runs/recent_advisories.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if len(sys.argv) >= 5 and sys.argv[1] == "_child":
    child(sys.argv[2], sys.argv[3], sys.argv[4])
else:
    main()
