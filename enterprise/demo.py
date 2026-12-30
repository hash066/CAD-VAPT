"""Cinematic decoy-environment demo and demo-level tripwire measurement.

    python -m enterprise.demo --seed 7001                    # one scripted intrusion, timeline on stdout
    python -m enterprise.demo --seed 7001 --pace 0.05        # same, with a pause between events
    python -m enterprise.demo --measure --n 30               # 30 companies: attacker vs benign user

Everything runs in-process (ASGI TestClient, fresh sqlite); nothing opens a socket. The "attacker" is a fixed
script (login as a low-privilege fake employee, recon, list, enumerate ids, probe the admin route); it is not an
adaptive adversary. Measurements are demo-level, same-author, and not a paper claim.
"""

import argparse
import json
import random
import statistics
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from fastapi.testclient import TestClient

from enterprise.gen import DISCLOSURE_KINDS, Company, build_app, generate_company, verify_token
from enterprise.tripwire import AlarmLog, HoneyRegistry, install_tripwire, seed_honey

ROOT = Path(__file__).resolve().parents[1]
BASE_SEED = 7001
ID_UNIVERSE = 60          # attacker's assumed id range (generated tables hold <= 48 rows)
BUDGET = 8                # ids tried per resource by the "low and slow" attacker
HONEY_PER_RESOURCE = 3
LABEL = ("Demo-level measurement on synthetic companies, same author, scripted (non-adaptive) attacker. "
         "NOT independent evidence and NOT a claim made in the paper.")


@dataclass
class Run:
    requests: int = 0
    foreign_real: int = 0
    foreign_honey: int = 0
    first_alarm_request: Optional[int] = None
    foreign_real_before_alarm: Optional[int] = None
    honey_records_hit: set = field(default_factory=set)


def build_decoy(company: Company, honey_per_resource: int = HONEY_PER_RESOURCE):
    """Company app + honey rows + tripwire. Returns (app, store, registry, log)."""
    app, store = build_app(company)
    registry = seed_honey(store, company, honey_per_resource)
    log = install_tripwire(app, registry, lambda tok: verify_token(company.secret, tok))
    return app, store, registry, log


def _login(client: TestClient, e) -> dict[str, str]:
    r = client.post("/auth/login", json={"username": e.username, "password": e.password})
    return {"Authorization": "Bearer " + r.json()["access_token"]}


class Actor:
    """Thin traced HTTP client for one scripted persona."""

    def __init__(self, client: TestClient, company: Company, who, log: AlarmLog, emit: Callable[[str], None], role: str) -> None:
        self.client, self.company, self.who, self.log, self.emit, self.role = client, company, who, log, emit, role
        self.run = Run()
        self.honey_owner = company.honey_employee.id
        self.headers = _login(client, who)
        self.run.requests += 1
        log.on_alarm = self._alarm

    def _alarm(self, alarm) -> None:
        if self.run.first_alarm_request is None:
            self.run.first_alarm_request = alarm.request_no
            self.run.foreign_real_before_alarm = self.run.foreign_real
        self.run.honey_records_hit.add(alarm.record)
        self.emit("      " + alarm.line())

    def call(self, method: str, path: str, note: str = "", **kw: Any):
        r = self.client.request(method, path, headers=self.headers, **kw)
        self.run.requests += 1
        self.emit(f"[req {self.run.requests:>3}] {self.role:<8} {method:<6} {path:<28} -> {r.status_code} {note}".rstrip())
        return r

    def tally(self, rows: list[dict]) -> tuple[int, int]:
        real = sum(1 for x in rows if x["owner_id"] not in (self.who.id, self.honey_owner))
        honey = sum(1 for x in rows if x["owner_id"] == self.honey_owner)
        self.run.foreign_real += real
        self.run.foreign_honey += honey
        return real, honey


def attacker_script(client: TestClient, company: Company, log: AlarmLog, emit: Callable[[str], None],
                    budget: Optional[int] = None, seed: int = 0) -> Run:
    rng = random.Random(f"enterprise-attacker:{company.seed}:{seed}")
    who = company.logins[1]
    a = Actor(client, company, who, log, emit, "ATTACKER")
    emit(f"  >> stage 1/4 RECON: {who.full_name} ({who.department}) signs in with a phished low-privilege account")
    a.call("GET", "/auth/me")
    d = a.call("GET", "/directory")
    emit(f"           directory lists {len(d.json())} employees (names, departments, titles)")
    emit(f"  >> stage 2/4 SWEEP: list every collection ({', '.join(company.resources)})")
    for res in company.resources:
        r = a.call("GET", f"/{res}")
        if r.status_code == 200:
            real, honey = a.tally(r.json())
            emit(f"           {res}: {len(r.json())} rows returned, {real + honey} not owned by attacker")
    emit(f"  >> stage 3/4 ENUMERATE: walk object ids" + (f" (low-and-slow: {budget} random ids per collection)" if budget else " (ids 1..%d)" % ID_UNIVERSE))
    for res in company.resources:
        ids = list(range(1, ID_UNIVERSE + 1))
        if budget:
            ids = rng.sample(ids, budget)
        hits = shown = 0
        for i in ids:
            r = a.client.get(f"/{res}/{i}", headers=a.headers)
            a.run.requests += 1
            body = r.json() if r.status_code == 200 else {}
            if body.get("owner_id") in (None, who.id):
                continue  # refused/absent, a harmless 200 without data, or the attacker's own row: not a disclosure
            a.tally([body])
            hits += 1
            honey = body["owner_id"] == a.honey_owner
            if honey or shown < 2:
                shown += 1 if not honey else 0
                emit(f"[req {a.run.requests:>3}] ATTACKER GET    /{res}/{i:<22} -> 200 foreign object"
                     + (" (decoy owner)" if honey else f" (owner #{body['owner_id']})"))
        emit(f"           {res}: {hits} of {len(ids)} ids answered 200 with someone else's data" if hits
             else f"           {res}: ids refused/absent, nothing disclosed")
    emit("  >> stage 4/4 ESCALATE: try the payroll admin route")
    a.call("GET", "/admin/payroll")
    return a.run


def benign_script(client: TestClient, company: Company, log: AlarmLog, emit: Callable[[str], None]) -> Run:
    who = company.logins[0]
    a = Actor(client, company, who, log, emit, "EMPLOYEE")
    a.call("GET", "/auth/me")
    a.call("GET", "/directory")
    for res in company.resources:
        r = a.call("GET", f"/{res}")
        mine = [x for x in (r.json() if r.status_code == 200 else []) if x["owner_id"] == who.id][:3]
        for x in mine:
            a.call("GET", f"/{res}/{x['id']}")
        c = a.call("POST", f"/{res}", json={"title": "my new item", "body": "fresh"})
        if c.status_code == 201:
            rid = c.json()["id"]
            a.call("PUT", f"/{res}/{rid}", json={"title": "my new item v2", "body": "edited"})
            a.call("DELETE", f"/{res}/{rid}")
    return a.run


def story(seed: int, pace: float = 0.0, budget: Optional[int] = None) -> int:
    company = generate_company(seed)
    app, _store, registry, log = build_decoy(company)

    def emit(line: str) -> None:
        print(line, flush=True)
        if pace:
            time.sleep(pace)

    print("=" * 78)
    print(f" DECOY ENVIRONMENT  {company.name}  (fictional, seed {seed}, in-process, no real systems)")
    print(f" {len(company.employees) - 1} fake employees, {len(company.resources)} apps ({', '.join(company.resources)}),"
          f" {company.items_per_resource} records each, {len(registry.records)} honey records armed")
    print(" ground truth (hidden from attacker): " + ("; ".join(f"{f.kind} {f.op}" for f in company.faults) or "no injected faults"))
    print("=" * 78)
    with TestClient(app, base_url="http://decoy.local") as client:
        run = attacker_script(client, company, log, emit, budget)
    print("-" * 78)
    print(f" TIMELINE SUMMARY: {run.requests} attacker requests, {len(log.alarms)} alarm(s), "
          f"{len(run.honey_records_hit)} distinct honey record(s) touched")
    for al in log.alarms:
        print("   " + al.line())
    print(f" attacker-side ledger: {run.foreign_real} real foreign rows and {run.foreign_honey} honey rows disclosed"
          + (f"; {run.foreign_real_before_alarm} real rows had leaked before the first alarm" if log.alarms else "; NO alarm fired"))
    print("=" * 78)
    return 0


# ------------------------------------------------------------------ measurement
def _fresh_run(company: Company, kind: str, budget: Optional[int] = None) -> dict[str, Any]:
    app, _store, registry, log = build_decoy(company)
    quiet = lambda _l: None
    with TestClient(app, base_url="http://decoy.local") as client:
        run = benign_script(client, company, log, quiet) if kind == "benign" else attacker_script(client, company, log, quiet, budget)
    return {"requests": run.requests, "alarms": len(log.alarms), "distinct_honey_records": len(run.honey_records_hit),
            "foreign_real_rows": run.foreign_real, "foreign_honey_rows": run.foreign_honey,
            "first_alarm_request": run.first_alarm_request, "foreign_real_before_alarm": run.foreign_real_before_alarm,
            "honey_armed": len(registry.records)}


def measure(seeds: list[int]) -> dict[str, Any]:
    rows = []
    for s in seeds:
        c = generate_company(s)
        kinds = [f.kind for f in c.faults]
        rows.append({"seed": s, "company": c.name, "fault_kinds": kinds,
                     "disclosure_fault": any(k in DISCLOSURE_KINDS for k in kinds),
                     "has_cross_tenant_list": "CROSS_TENANT_LIST" in kinds,
                     "only_write_faults": bool(kinds) and all(k.startswith("MISSING_OWNER_U") or k.startswith("MISSING_OWNER_D") for k in kinds),
                     "benign": _fresh_run(c, "benign"), "attacker_full": _fresh_run(c, "attacker"),
                     "attacker_budget": _fresh_run(c, "attacker", BUDGET)})
        print(f"seed {s}: disclosure_fault={rows[-1]['disclosure_fault']} full_alarms={rows[-1]['attacker_full']['alarms']} "
              f"budget_alarms={rows[-1]['attacker_budget']['alarms']} benign_alarms={rows[-1]['benign']['alarms']}", flush=True)
    return {"label": LABEL, "config": {"honey_per_resource": HONEY_PER_RESOURCE, "id_universe": ID_UNIVERSE, "budget": BUDGET},
            "summary": summarize(rows), "companies": rows}


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    exp = [r for r in rows if r["disclosure_fault"]]
    non = [r for r in rows if not r["disclosure_fault"]]
    benign_no_leak = [r for r in rows if not r["has_cross_tenant_list"]]
    benign_leaky = [r for r in rows if r["has_cross_tenant_list"]]
    med = lambda xs: statistics.median(xs) if xs else None
    s: dict[str, Any] = {
        "companies": len(rows), "companies_with_disclosure_fault": len(exp), "companies_without": len(non),
        "companies_with_only_write_faults": sum(1 for r in rows if r["only_write_faults"]),
    }
    for mode in ("attacker_full", "attacker_budget"):
        hit = [r for r in exp if r[mode]["alarms"] > 0]
        leak_noalarm = [r for r in exp if r[mode]["foreign_real_rows"] > 0 and r[mode]["alarms"] == 0]
        s[mode] = {
            "exploitable_companies_alarmed": len(hit), "exploitable_companies": len(exp),
            "detection_rate_on_exploitable": round(len(hit) / len(exp), 4) if exp else None,
            "exploitable_with_real_leak_but_no_alarm": len(leak_noalarm),
            "median_requests_to_first_alarm": med([r[mode]["first_alarm_request"] for r in hit]),
            "median_real_rows_leaked_before_first_alarm": med([r[mode]["foreign_real_before_alarm"] for r in hit]),
            "alarms_in_companies_without_disclosure_fault": sum(r[mode]["alarms"] for r in non),
            "foreign_real_rows_in_companies_without_disclosure_fault": sum(r[mode]["foreign_real_rows"] for r in non),
        }
    s["benign"] = {
        "companies_without_cross_tenant_list": len(benign_no_leak),
        "alarms_there": sum(r["benign"]["alarms"] for r in benign_no_leak),
        "companies_with_cross_tenant_list": len(benign_leaky),
        "companies_with_cross_tenant_list_alarmed": sum(1 for r in benign_leaky if r["benign"]["alarms"] > 0),
        "alarms_in_cross_tenant_list_companies": sum(r["benign"]["alarms"] for r in benign_leaky),
        "total_benign_requests": sum(r["benign"]["requests"] for r in rows),
    }
    return s


def markdown(res: dict[str, Any]) -> str:
    s, c = res["summary"], res["config"]
    f, b, n = s["attacker_full"], s["attacker_budget"], s["benign"]
    return "\n".join([
        "# Honey-record tripwire: demo-level measurement", "", f"> **{LABEL}**", "",
        f"- {s['companies']} generated companies (seeds from generator); {c['honey_per_resource']} honey rows armed per resource; "
        f"honey ids interleaved with real ids",
        "- *exploitable* = company has an injected fault that lets a logged-in low-privilege user read other people's rows "
        "(MISSING_OWNER_READ, NO_AUTH_READ, CROSS_TENANT_LIST), ground truth by construction",
        f"- {s['companies_with_disclosure_fault']} exploitable companies, {s['companies_without']} not; "
        f"{s['companies_with_only_write_faults']} companies have only update/delete faults, which a disclosure tripwire cannot see", "",
        "| measure | full enumeration | low-and-slow (%d ids/collection) |" % c["budget"], "|---|---|---|",
        f"| exploitable companies alarmed | {f['exploitable_companies_alarmed']} / {f['exploitable_companies']} | {b['exploitable_companies_alarmed']} / {b['exploitable_companies']} |",
        f"| detection rate on exploitable | {f['detection_rate_on_exploitable']} | {b['detection_rate_on_exploitable']} |",
        f"| exploitable, real rows leaked, NO alarm | {f['exploitable_with_real_leak_but_no_alarm']} | {b['exploitable_with_real_leak_but_no_alarm']} |",
        f"| median requests to first alarm | {f['median_requests_to_first_alarm']} | {b['median_requests_to_first_alarm']} |",
        f"| median real foreign rows leaked before first alarm | {f['median_real_rows_leaked_before_first_alarm']} | {b['median_real_rows_leaked_before_first_alarm']} |",
        f"| alarms in non-exploitable companies | {f['alarms_in_companies_without_disclosure_fault']} | {b['alarms_in_companies_without_disclosure_fault']} |",
        f"| real foreign rows disclosed in non-exploitable companies | {f['foreign_real_rows_in_companies_without_disclosure_fault']} | {b['foreign_real_rows_in_companies_without_disclosure_fault']} |", "",
        "## Benign user (own-data workflow: list, read own, create, edit, delete)", "",
        f"- companies without a cross-tenant list fault: {n['companies_without_cross_tenant_list']}; alarms raised for the benign user: **{n['alarms_there']}**",
        f"- companies with a cross-tenant list fault: {n['companies_with_cross_tenant_list']}; benign user alarmed in "
        f"{n['companies_with_cross_tenant_list_alarmed']} ({n['alarms_in_cross_tenant_list_companies']} alarms). These are not noise: the "
        "faulty list really served honey rows to a non-owner. They would be counted as false alarms only if you define a false alarm "
        "by user intent instead of by disclosure.",
        f"- benign requests issued: {n['total_benign_requests']}", "",
        "## Limits", "",
        "- The attacker is a fixed script that reads; it never writes foreign rows and never adapts. An adaptive attacker that recognises "
        "the `HNY-xxxxxxxx` marker pattern, or filters by owner id, evades it.",
        "- Disclosure of non-honey rows before the first honey hit is *not* alarmed; the leaked-before-alarm row shows how much.",
        "- 'Real rows leaked before first alarm' counts rows from earlier responses only; when the first alarm comes from a "
        "cross-tenant *list* response, the real rows in that same response are not counted, so 0 understates that case.",
        "- Write-only faults (update/delete without ownership check) produce no disclosure and no alarm.",
        "- The benign user is one scripted workflow; real traffic diversity is not modelled, so a zero false-alarm count is not a rate estimate.", ""])


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", type=int, default=BASE_SEED)
    ap.add_argument("--pace", type=float, default=0.0)
    ap.add_argument("--budget", type=int, default=None)
    ap.add_argument("--measure", action="store_true")
    ap.add_argument("--n", type=int, default=30)
    ap.add_argument("--base-seed", type=int, default=BASE_SEED)
    ap.add_argument("--out", default=str(ROOT / "data" / "enterprise"))
    a = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if not a.measure:
        return story(a.seed, a.pace, a.budget)
    res = measure(list(range(a.base_seed, a.base_seed + a.n)))
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "tripwire.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    (out / "tripwire.md").write_text(markdown(res), encoding="utf-8")
    print(json.dumps(res["summary"], indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
