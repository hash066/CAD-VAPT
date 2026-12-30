"""Background guard: watch an app while a coding agent (or you) edits it, and alert on security regressions.

    cad-vapt-guard --app-root path\\to\\app              # watch in a terminal (or a Cursor task)
    cad-vapt-guard --app-root path\\to\\app --once       # check now, exit 0 = OK, 1 = ALERT
    cad-vapt-guard hook stop                            # Cursor hook: run when the agent finishes
    cad-vapt-guard init-cursor --app-root path\\to\\app  # write the Cursor MCP, hook, rule and task files

How it works (local only, no network, nothing leaves the machine):
  1. The app is snapshotted as the "last known good" version and the security tests run once (state in <app>/.cad-vapt/).
  2. When edits settle, the app is diffed against the snapshot, CAD-VAPT picks the security tests that diff needs
     (default strategy cad_d), only those run, and the result is compared with the snapshot's own results.
  3. A test that passed before and now fails is an ALERT. The snapshot is NOT updated, so the next edit is still judged against
     the last good version. A passing run moves the snapshot forward.
  4. The watcher, the Cursor hook and the MCP tool share that state. A lock keeps two runs from testing the same folder at once,
     and a content fingerprint means identical code is never tested twice.

It is a safety net, not a scanner: it only knows the tests the project already has, and a passing run is not proof of security.
Missing tests mean missing alerts.
"""
from __future__ import annotations

import argparse
import contextlib
import difflib
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable

SUFFIXES = {".py"}
STATE_NAME = ".cad-vapt"
SKIP_DIRS = {"__pycache__", ".pytest_cache", ".git", ".venv", "venv", "node_modules", "data", ".mypy_cache", STATE_NAME}

RED, GREEN, YELLOW, CYAN, DIM, RESET, BOLD = "\033[91m", "\033[92m", "\033[93m", "\033[96m", "\033[90m", "\033[0m", "\033[1m"


@dataclass
class CheckResult:
    changed: list[str] = field(default_factory=list)
    summaries: dict[str, tuple[int, int]] = field(default_factory=dict)  # file -> (added, removed)
    removed_lines: list[str] = field(default_factory=list)
    selected: list[str] = field(default_factory=list)
    outcomes: dict[str, str] = field(default_factory=dict)
    newly_failing: list[str] = field(default_factory=list)
    duration_s: float = 0.0
    n_ran: int = 0
    note: str = ""
    cached: bool = False
    error: str = ""  # set when the selected tests produced no results: never reported as OK
    supply: list[dict] = field(default_factory=list)  # dependency / agent-config findings (see cad_vapt.supply)

    @property
    def supply_alerts(self) -> list[dict]:
        from cad_vapt.supply import alerts

        return alerts(self.supply)

    @property
    def ok(self) -> bool:
        return not self.newly_failing and not self.supply_alerts

    def to_status(self, fingerprint: str) -> dict:
        d = asdict(self)
        d["outcomes"] = {}  # not stored; n_ran keeps the count
        d["summaries"] = {k: list(v) for k, v in self.summaries.items()}
        d.update({"state": "error" if self.error else ("ok" if self.ok else "alert"), "fingerprint": fingerprint, "ts": time.time()})
        return d

    @classmethod
    def from_status(cls, st: dict) -> "CheckResult":
        return cls(
            changed=list(st.get("changed", [])),
            summaries={k: tuple(v) for k, v in st.get("summaries", {}).items()},
            removed_lines=list(st.get("removed_lines", [])),
            selected=list(st.get("selected", [])),
            newly_failing=list(st.get("newly_failing", [])),
            duration_s=float(st.get("duration_s", 0.0)),
            n_ran=int(st.get("n_ran", 0)),
            note=st.get("note", ""),
            error=st.get("error", ""),
            supply=list(st.get("supply", [])),
            cached=True,
        )


# ----------------------------------------------------------------------------- files, snapshot, diff
def _source_files(root: Path) -> list[Path]:
    out = []
    for p in root.rglob("*"):
        if not p.is_file() or p.suffix.lower() not in SUFFIXES:
            continue
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts[:-1]):
            continue
        out.append(p)
    return out


EXTRA_GLOBS = ("requirements*.txt", "pyproject.toml", "*mcp*.json*", ".cursor/*mcp*.json*", ".vscode/*mcp*.json*",
               ".cursor/hooks.json", ".vscode/tasks.json")


def _extra_files(root: Path) -> list[Path]:
    """Dependency pins and agent configs (MCP, hooks, tasks): not tested, but watched for supply-chain changes."""
    found: dict[str, Path] = {}
    for g in EXTRA_GLOBS:
        for p in root.glob(g):
            if p.is_file():
                found[p.relative_to(root).as_posix()] = p
    return [found[k] for k in sorted(found)]


def _tracked_files(root: Path) -> list[Path]:
    return _source_files(root) + _extra_files(root)


def stamp(root: Path) -> dict[str, tuple[int, int]]:
    """(mtime_ns, size) per tracked file; used only to notice that something changed."""
    out: dict[str, tuple[int, int]] = {}
    for p in _tracked_files(root):
        try:
            st = p.stat()
        except OSError:
            continue
        out[p.relative_to(root).as_posix()] = (st.st_mtime_ns, st.st_size)
    return out


def fingerprint(root: Path) -> str:
    """Content hash of every source file: identical code gives an identical fingerprint whatever the timestamps."""
    h = hashlib.sha1()
    for p in sorted(_tracked_files(root)):
        h.update(p.relative_to(root).as_posix().encode())
        h.update(b"\0")
        try:
            h.update(p.read_bytes())
        except OSError:
            continue
        h.update(b"\0")
    return h.hexdigest()


def snapshot(app: Path, dest: Path) -> None:
    if dest.exists():
        shutil.rmtree(dest, ignore_errors=True)
    shutil.copytree(app, dest, ignore=shutil.ignore_patterns(*SKIP_DIRS, "*.db", "*.pyc", "*.xml"))


def diff_files(baseline: Path, app: Path) -> tuple[list[str], dict[str, tuple[int, int]], list[str]]:
    """Changed relative paths, per-file (added, removed) line counts, and a few removed source lines."""
    base = {p.relative_to(baseline).as_posix() for p in _tracked_files(baseline)}
    cur = {p.relative_to(app).as_posix() for p in _tracked_files(app)}
    changed, sums, removed_lines = [], {}, []
    for rel in sorted(base | cur):
        a = (baseline / rel).read_text(encoding="utf-8", errors="replace").splitlines() if rel in base else []
        b = (app / rel).read_text(encoding="utf-8", errors="replace").splitlines() if rel in cur else []
        if a == b:
            continue
        changed.append(rel)
        add = rem = 0
        for line in difflib.unified_diff(a, b, lineterm="", n=0):
            if line.startswith("+") and not line.startswith("+++"):
                add += 1
            elif line.startswith("-") and not line.startswith("---"):
                rem += 1
                if len(removed_lines) < 5 and line[1:].strip():
                    removed_lines.append(f"{rel}: {line[1:].strip()}")
        sums[rel] = (add, rem)
    return changed, sums, removed_lines


def check(
    baseline: Path,
    app: Path,
    base_outcomes: dict[str, str],
    *,
    strategy: str = "cad_d",
    select_fn: Callable | None = None,
    runner: Callable | None = None,
) -> CheckResult:
    """Diff app vs baseline, select security tests for that diff, run them, compare with the baseline results."""
    if select_fn is None:
        from cad_vapt.api import select_from_dirs as select_fn  # lazy: keeps import light for tests
    if runner is None:
        from pipeline.experiment import run_pytest_subset as runner
    res = CheckResult()
    res.changed, res.summaries, res.removed_lines = diff_files(baseline, app)
    if not res.changed:
        res.note = "no source change"
        return res
    try:
        from cad_vapt.supply import compare

        res.supply = compare(baseline, app)
    except Exception as exc:  # a broken supply check must never hide the test result
        res.supply = []
        res.note = f"supply check failed: {exc!r}"
    if not any(c.endswith(".py") for c in res.changed):
        res.note = "dependency or agent-config change only: no security tests needed" + (f" ({res.note})" if res.note else "")
        return res
    plan = select_fn(baseline, app, strategy=strategy)
    # only real test files of the app itself: never the guard's own state folder (it holds a copy of the tests)
    res.selected = [t for t in plan.property_tests if STATE_NAME not in Path(t).parts and (app / t).is_file()]
    if not res.selected:
        res.note = f"strategy {strategy} selected no security tests for this change"
        return res
    run = runner(app, res.selected)
    res.outcomes = dict(run.outcomes)
    res.n_ran = len(res.outcomes)
    res.duration_s = float(run.duration_s)
    if not res.outcomes:
        res.error = "the selected security tests produced no results (pytest did not run them); this is NOT an OK"
        return res
    res.newly_failing = sorted(t for t, o in res.outcomes.items() if o != "passed" and base_outcomes.get(t) == "passed")
    return res


# ----------------------------------------------------------------------------- shared state, lock
def state_dir(app: Path, override: Path | None = None) -> Path:
    return Path(override) if override else app / STATE_NAME


@contextlib.contextmanager
def locked(sd: Path, timeout: float = 300.0):
    """Only one process runs tests for this app at a time; others wait, then find the cached result."""
    sd.mkdir(parents=True, exist_ok=True)
    lock = sd / "lock"
    end = time.time() + timeout
    while True:
        try:
            fd = os.open(str(lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.write(fd, f"{os.getpid()} {time.time():.0f}".encode())
            os.close(fd)
            break
        except FileExistsError:
            try:
                if time.time() - lock.stat().st_mtime > 600:  # stale lock from a crashed run
                    lock.unlink(missing_ok=True)
                    continue
            except OSError:
                continue
            if time.time() > end:
                raise TimeoutError("another CAD-VAPT check is still running")
            time.sleep(0.4)
    try:
        yield
    finally:
        lock.unlink(missing_ok=True)


def read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def write_json(path: Path, data: dict) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
    tmp.replace(path)


def has_baseline(sd: Path) -> bool:
    return (sd / "last_good").is_dir() and (sd / "outcomes.json").is_file()


def make_baseline(app: Path, sd: Path, runner: Callable | None = None) -> dict[str, str]:
    """Snapshot the app as last known good and run the whole security suite once."""
    if runner is None:
        from pipeline.experiment import run_pytest_subset as runner
    sd.mkdir(parents=True, exist_ok=True)
    snapshot(app, sd / "last_good")
    run = runner(sd / "last_good", [])
    outcomes = dict(run.outcomes)
    write_json(sd / "outcomes.json", outcomes)
    write_json(sd / "status.json", {"state": "ok", "fingerprint": fingerprint(app), "ts": time.time(), "changed": [], "note": "baseline", "n_ran": len(outcomes)})
    return outcomes


def run_check(
    app: Path,
    sd: Path,
    *,
    strategy: str = "cad_d",
    force: bool = False,
    select_fn: Callable | None = None,
    runner: Callable | None = None,
    wait: float = 300.0,
) -> CheckResult:
    """The one entry point used by the watcher, the Cursor hook and MCP: locked, cached by content fingerprint, state shared."""
    with locked(sd, timeout=wait):
        fp = fingerprint(app)
        st = read_json(sd / "status.json")
        if not force and st.get("fingerprint") == fp and st.get("state") in ("ok", "alert") and has_baseline(sd):
            return CheckResult.from_status(st)
        if not has_baseline(sd):
            make_baseline(app, sd, runner)
            return CheckResult(note="baseline created", n_ran=len(read_json(sd / "outcomes.json")))
        base = read_json(sd / "outcomes.json")
        res = check(sd / "last_good", app, base, strategy=strategy, select_fn=select_fn, runner=runner)
        if res.ok and res.changed and not res.error:  # passing run: this version becomes the new last known good
            snapshot(app, sd / "last_good")
            base.update({t: o for t, o in res.outcomes.items() if o == "passed"})
            write_json(sd / "outcomes.json", base)
        write_json(sd / "status.json", res.to_status(fp))
        return res


def accept_current(app: Path, sd: Path, runner: Callable | None = None) -> dict[str, str]:
    """Promote the current files to last known good (after a human decision), refreshing the baseline results."""
    with locked(sd):
        return make_baseline(app, sd, runner)


# ----------------------------------------------------------------------------- reporting
def _stamp_time() -> str:
    return time.strftime("%H:%M:%S")


def notify(title: str, message: str) -> None:
    """Optional Windows balloon notification (non-blocking). Silently does nothing elsewhere."""
    if sys.platform != "win32":
        return
    msg = message.replace("'", "").replace('"', "")[:180]
    ps = (
        "Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing; "
        "$n = New-Object System.Windows.Forms.NotifyIcon; $n.Icon = [System.Drawing.SystemIcons]::Warning; $n.Visible = $true; "
        f"$n.ShowBalloonTip(8000, '{title}', '{msg}', [System.Windows.Forms.ToolTipIcon]::Warning); Start-Sleep -Seconds 9; $n.Dispose()"
    )
    try:
        subprocess.Popen(["powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        pass


def report(res: CheckResult, strategy: str, out=print) -> None:
    files = ", ".join(f"{f} (+{a} -{r})" for f, (a, r) in res.summaries.items())
    out(f"{DIM}[{_stamp_time()}]{RESET} {BOLD}change detected{RESET}:")
    out(f"           {files}")
    width = shutil.get_terminal_size((110, 30)).columns
    for line in res.removed_lines[:3]:
        out(f"           {DIM}removed  {line[: max(30, width - 22)]}{RESET}")
    report_supply(res.supply, out, width)
    if res.error:
        out(f"           {YELLOW}{BOLD}WARNING{RESET}{YELLOW}  {res.error}{RESET}")
        return
    if res.note:
        out(f"           {YELLOW}{res.note}{RESET}")
        if res.supply_alerts:
            out(f"           {YELLOW}Snapshot kept: accept with --accept once a human has reviewed it.{RESET}")
        return
    out(f"           {CYAN}plan ({strategy}){RESET}: {len(res.selected)} security test files selected")
    if res.ok:
        out(f"           {GREEN}OK{RESET}  {res.n_ran} tests ran in {res.duration_s:.1f}s: no regression")
        return
    if res.newly_failing:
        out(f"           {RED}{BOLD}ALERT{RESET}{RED}  {len(res.newly_failing)} test(s) that passed before now FAIL:{RESET}")
        for t in res.newly_failing[:6]:
            out(f"             {RED}x{RESET} {t.split('::')[-1]}  {DIM}({t.split('::')[0].split('/')[-1]}){RESET}")
    out(f"           {YELLOW}Snapshot kept: next edit is compared with the last good version.{RESET}")


SEV_COLOR = {"critical": RED, "high": RED, "medium": YELLOW, "low": DIM, "review": CYAN, "info": DIM}


def report_supply(findings: list[dict], out=print, width: int = 110) -> None:
    for f in findings:
        sev = f.get("severity", "info")
        col = SEV_COLOR.get(sev, DIM)
        out(f"           {col}{BOLD}{sev.upper():<8}{RESET}{col} {f['title']}{RESET}")
        out(f"           {DIM}         {f['detail'][: max(40, width - 24)]}{RESET}")
        for s in f.get("sources", [])[:1]:
            out(f"           {DIM}         source: {s.get('url', '')}{RESET}")


def supply_startup(app: Path, out=print) -> list[dict]:
    """Shown once when the guard starts: advisories the pinned dependencies already match."""
    from cad_vapt.supply import current_findings

    found = current_findings(app)
    if found:
        out(f"{BOLD}Dependency advisories matching this project's pins{RESET} {DIM}(curated list, not a full database){RESET}")
        report_supply(found, out)
    return found


def alert_message(res: CheckResult) -> str:
    if not res.newly_failing and res.supply_alerts:
        items = "; ".join(f["title"] for f in res.supply_alerts[:4])
        return (
            f"CAD-VAPT guard: supply-chain / agent-config alert after your last edits: {items}. "
            f"{res.supply_alerts[0]['detail'][:300]} Do not add or keep this without the user's explicit approval; "
            f"revert it or ask the user to review it."
        )
    names = ", ".join(t.split("::")[-1] for t in res.newly_failing[:6])
    more = f" (+{len(res.newly_failing) - 6} more)" if len(res.newly_failing) > 6 else ""
    files = ", ".join(res.changed[:4])
    return (
        f"CAD-VAPT guard: your last edits to {files} made {len(res.newly_failing)} security test(s) fail that passed before: "
        f"{names}{more}. Do not weaken or delete these tests. Either fix the code so they pass again, or explain clearly why the "
        f"behaviour change is intended and what replaces the protection."
    )


# ----------------------------------------------------------------------------- Cursor hooks
def _log(sd: Path, text: str) -> None:
    try:
        sd.mkdir(parents=True, exist_ok=True)
        with (sd / "hook.log").open("a", encoding="utf-8") as f:
            f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {text}\n")
    except OSError:
        pass


def hook_main(argv: list[str], stdin_text: str | None = None, out=print) -> int:
    """Cursor hook entry. `stop`: check when the agent finishes and send ALERT back as a follow-up message.
    `after-edit`: cheap marker only. Always exits 0 and prints JSON; any problem fails open (empty JSON)."""
    kind = argv[0] if argv else "stop"
    raw = stdin_text if stdin_text is not None else (sys.stdin.read() if not sys.stdin.isatty() else "")
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except ValueError:
        payload = {}
    roots = payload.get("workspace_roots") or []
    app = Path(os.environ.get("CAD_VAPT_APP_ROOT") or (roots[0] if roots else os.getcwd())).resolve()
    sd = state_dir(app)
    if not (app / "tests").is_dir():
        out("{}")
        return 0
    _log(sd, f"hook {kind} payload_keys={sorted(payload)} status={payload.get('status')} loop_count={payload.get('loop_count')}")
    if kind == "after-edit":
        sd.mkdir(parents=True, exist_ok=True)
        (sd / "pending").write_text(str(time.time()), encoding="utf-8")
        out("{}")
        return 0
    if payload.get("status") in ("aborted", "error"):
        out("{}")
        return 0
    try:
        res = run_check(app, sd, strategy=os.environ.get("CAD_VAPT_STRATEGY", "cad_d"), wait=110)
    except Exception as exc:  # fail open: a broken checker must never block the agent
        _log(sd, f"hook error {exc!r}")
        out("{}")
        return 0
    if res.error:
        _log(sd, f"hook stop -> checker error (fail open): {res.error}")
        out("{}")
        return 0
    if res.ok:
        _log(sd, f"hook stop -> OK cached={res.cached}")
        out("{}")
        return 0
    msg = alert_message(res)
    _log(sd, f"hook stop -> ALERT cached={res.cached} failing={res.newly_failing}")
    out(json.dumps({"followup_message": msg}))
    return 0


# ----------------------------------------------------------------------------- main loop and CLI
def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "hook":
        return hook_main(argv[1:])
    if argv and argv[0] == "init-cursor":
        from cad_vapt.cursor_setup import main as init_main

        return init_main(argv[1:])
    ap = argparse.ArgumentParser(description="Watch an app and alert when an edit breaks a security test that passed before.")
    ap.add_argument("--app-root", type=Path, default=Path.cwd(), help="App directory (contains app/ and tests/).")
    ap.add_argument("--strategy", default="cad_d")
    ap.add_argument("--poll", type=float, default=1.0, help="Seconds between file scans.")
    ap.add_argument("--settle", type=float, default=2.0, help="Seconds without further edits before checking.")
    ap.add_argument("--notify", action="store_true", help="Also show a Windows desktop notification on ALERT.")
    ap.add_argument("--max-checks", type=int, default=0, help="Exit after this many checks (0 = run until Ctrl+C).")
    ap.add_argument("--once", action="store_true", help="Check now and exit: 0 = OK, 1 = ALERT.")
    ap.add_argument("--json", action="store_true", help="With --once: print the result as JSON.")
    ap.add_argument("--accept", action="store_true", help="Promote the current files to last known good and exit.")
    ap.add_argument("--reset", action="store_true", help="Discard saved state and take a new baseline first.")
    ap.add_argument("--state-dir", type=Path, default=None, help="Where shared state lives (default <app>/.cad-vapt).")
    args = ap.parse_args(argv)
    app = args.app_root.resolve()
    if not (app / "tests").is_dir():
        print(f"{RED}no tests/ folder under {app}{RESET}", file=sys.stderr)
        return 2
    sd = state_dir(app, args.state_dir)
    if args.reset and sd.exists():
        shutil.rmtree(sd, ignore_errors=True)
    if args.accept:
        out = accept_current(app, sd)
        print(f"accepted current files as last known good ({len(out)} tests recorded)")
        return 0
    if not has_baseline(sd):
        print(f"{BOLD}CAD-VAPT guard{RESET} taking a baseline of {app} ...")
        t0 = time.perf_counter()
        with locked(sd):
            base = make_baseline(app, sd)
        bad = [t for t, o in base.items() if o != "passed"]
        print(f"baseline: {len(base)} security tests, {len(base) - len(bad)} pass ({time.perf_counter() - t0:.1f}s)"
              + (f"; {len(bad)} already failing, ignored" if bad else ""))
    if not args.json and not args.accept:
        try:
            supply_startup(app)
        except Exception as exc:
            print(f"{DIM}(supply check skipped: {exc!r}){RESET}")
    if args.once:
        res = run_check(app, sd, strategy=args.strategy)
        if args.json:
            print(json.dumps(res.to_status(fingerprint(app)), indent=1))
        elif res.changed:
            report(res, args.strategy)
        else:
            print("no change since the last good version")
        return 0 if res.ok else 1
    print(f"{BOLD}CAD-VAPT guard{RESET} watching {app}")
    print(f"{DIM}Local only. Strategy {args.strategy}. Edits are judged against the last known good snapshot ({STATE_NAME}).{RESET}")
    print(f"{DIM}Waiting for edits... (Ctrl+C to stop){RESET}")
    last_seen = stamp(app)
    pending_since: float | None = None
    if fingerprint(app) != read_json(sd / "status.json").get("fingerprint"):
        pending_since = time.monotonic() - args.settle  # edited since the last check: check right away
    checks = 0
    try:
        while True:
            time.sleep(args.poll)
            cur = stamp(app)
            if cur != last_seen:
                last_seen = cur
                pending_since = time.monotonic()
                continue
            if pending_since is None or time.monotonic() - pending_since < args.settle:
                continue
            pending_since = None
            try:
                res = run_check(app, sd, strategy=args.strategy)
            except TimeoutError:
                continue
            if not res.changed:
                continue
            report(res, args.strategy)
            checks += 1
            if not res.ok and args.notify:
                notify("CAD-VAPT guard", f"{len(res.newly_failing)} security test(s) now fail after your last edit")
            if args.max_checks and checks >= args.max_checks:
                break
    except KeyboardInterrupt:
        print("\nguard stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
