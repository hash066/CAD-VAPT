from fastapi import FastAPI, Response
from fastapi.responses import HTMLResponse

from cad_vapt.webchecks import check_app, check_files, new_findings


def _keys(fs):
    return {f["key"] for f in fs}


def test_dynamic_checks_flag_headers_cookie_cors_xss():
    app = FastAPI()

    @app.get("/")
    def root(response: Response):
        response.set_cookie("session", "x")
        return {"ok": 1}

    @app.get("/page", response_class=HTMLResponse)
    def page(q: str = ""):
        return f"<p>{q}</p>"

    @app.middleware("http")
    async def cors(request, call_next):
        r = await call_next(request)
        if origin := request.headers.get("origin"):
            r.headers["access-control-allow-origin"] = origin
            r.headers["access-control-allow-credentials"] = "true"
        return r

    keys = _keys(check_app(app))
    assert "web:header:content-security-policy" in keys
    assert "web:cookie:session:HttpOnly" in keys and "web:cookie:session:Secure" in keys
    assert "web:cors:reflect" in keys
    assert "web:xss:/page" in keys


def test_hardened_app_has_no_dynamic_findings_for_json():
    app = FastAPI()

    @app.get("/")
    def root():
        return {"ok": 1}

    @app.middleware("http")
    async def sec(request, call_next):
        r = await call_next(request)
        for k, v in {"x-content-type-options": "nosniff", "x-frame-options": "DENY", "content-security-policy": "default-src 'none'",
                     "referrer-policy": "no-referrer", "permissions-policy": "geolocation=()"}.items():
            r.headers[k] = v
        return r

    assert check_app(app) == []


def test_static_secret_and_env(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "cfg.py").write_text('SECRET_KEY = "s3cr3t-value-123456"\nTOKEN = "changeme-please"\n', encoding="utf-8")
    (tmp_path / ".env").write_text("A=1\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "t.py").write_text('password = "should-be-ignored-1"\n', encoding="utf-8")
    fs = check_files(tmp_path)
    titles = " ".join(f["title"] for f in fs)
    assert "hard-coded credential in app/cfg.py:1" in titles
    assert "Environment file committed" in titles
    assert "s3cr3t-value-123456" not in " ".join(f["detail"] for f in fs)  # masked
    assert "t.py" not in titles and "changeme" not in titles


def test_new_findings_only_what_edit_introduced():
    base = [{"key": "web:a"}]
    cur = [{"key": "web:a"}, {"key": "web:b"}]
    assert new_findings(base, cur) == [{"key": "web:b"}]
