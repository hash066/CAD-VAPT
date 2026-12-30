import json
import subprocess

from authz import study

JOB = {"set": "v0", "app": "a1", "target": "a1"}


def _setup(monkeypatch, tmp_path, fake):
    monkeypatch.setattr(study, "OUT", tmp_path)
    (tmp_path / "rows").mkdir()
    monkeypatch.setattr(study.subprocess, "run", fake)
    return tmp_path / "rows" / f"{study.job_id(JOB)}.json"


def test_dead_worker_records_exit_code_and_stderr(monkeypatch, tmp_path):
    def fake(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 3221225794, "", "boom")

    _setup(monkeypatch, tmp_path, fake)

    row = study.run_job(JOB)

    assert row["status"] == "worker_failed"
    assert row["returncode"] == 3221225794
    assert "boom" in row["error"]


def test_failed_row_is_retried_on_the_next_run(monkeypatch, tmp_path):
    def fake(cmd, **kw):
        out = cmd[cmd.index("--out") + 1]
        with open(out, "w", encoding="utf-8") as f:
            json.dump({"status": "ok"}, f)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    path = _setup(monkeypatch, tmp_path, fake)
    path.write_text(json.dumps({"status": "worker_failed"}), encoding="utf-8")

    assert study.run_job(JOB)["status"] == "ok"
