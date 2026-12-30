import importlib.util

from fastapi.testclient import TestClient

from cad_vapt import cockpit, intel

SNAP = {"window": ["2026-10-01", "2026-10-31"], "fetched_at": "t", "kev_added": [{"id": "CVE-X", "vendor": "v", "product": "p"}], "cves": [
    {"id": "CVE-2026-1", "package": "pillow", "cvss": 9.2, "severity": "CRITICAL", "in_kev": False, "published": "2026-10-02", "summary": "s",
     "ranges": [{"vendor": "python", "product": "pillow", "version": "*", "versionStartIncluding": "2.0.0", "versionEndExcluding": "13.0.0"}], "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-1"},
    {"id": "CVE-2026-2", "package": "pillow", "cvss": 6.0, "severity": "MEDIUM", "in_kev": False, "published": "2026-10-03", "summary": "s",
     "ranges": [{"vendor": "python", "product": "pillow", "version": "*", "versionEndExcluding": "9.0.0"}], "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-2"}]}


def test_version_ranges():
    r = {"version": "*", "versionStartIncluding": "2.0.0", "versionEndExcluding": "13.0.0"}
    assert intel.version_in("10.2.0", r) and not intel.version_in("13.0.0", r) and not intel.version_in("1.9", r)


def test_match_groups_by_package_and_respects_pins():
    f = intel.match({"pillow": "10.2.0", "fastapi": "0.1"}, SNAP)
    assert len(f) == 1 and f[0]["severity"] == "critical" and f[0]["cves"] == ["CVE-2026-1"] and f[0]["fixed"] == "13.0.0"
    assert intel.match({"pillow": "13.0.0"}, SNAP) == [] and intel.match({"pillow": ""}, SNAP) == []


def test_kev_makes_critical():
    snap = {"window": ["2026-10-01", "x"], "cves": [dict(SNAP["cves"][1], in_kev=True, ranges=[{"version": "*", "versionEndExcluding": "9.0.0"}])]}
    assert intel.match({"pillow": "8.0.0"}, snap)[0]["severity"] == "critical"


def test_cockpit_state_and_pdf(tmp_path, monkeypatch):
    (tmp_path / "tests").mkdir()
    (tmp_path / "requirements.txt").write_text("pillow==10.2.0\n", encoding="utf-8")
    monkeypatch.setattr(intel, "load", lambda path=intel.SNAPSHOT: SNAP)
    c = TestClient(cockpit.create_app(tmp_path))
    st = c.get("/api/state").json()
    assert st["intel"]["matches"][0]["title"].startswith("pillow==10.2.0") and st["intel"]["kev_added"] == 1
    assert "CAD-VAPT Cockpit" in c.get("/").text
    pdf = c.get("/report.pdf")
    if importlib.util.find_spec("reportlab") is None:
        # Optional extra not installed: the endpoint must say how to fix it, not 500.
        assert pdf.status_code == 501 and "cad-vapt[cockpit]" in pdf.json()["detail"]
    else:
        assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"
