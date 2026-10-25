from pipeline.app_model import parse_tree
from pipeline.plugins.routes import parse_express, parse_flask, parse_gin, parse_spring
from pipeline.schemas import SCHEMA_VERSION, TestPlan


def test_express_routes():
    src = """
    const app = express();
    app.get('/health', (req, res) => res.send('ok'));
    app.post('/notes/:id/files', auth, upload);
    """
    routes = parse_express(src, "src/index.js")
    keys = {r.key() for r in routes}
    assert "GET /health" in keys
    assert "POST /notes/:id/files" in keys


def test_flask_route_not_fastapi_get():
    flask = """
    @app.route('/items/<int:id>', methods=['GET', 'POST'])
    def item(id):
        return {}
    """
    fastapi = """
    @app.get("/health")
    def health():
        return {}
    """
    flask_keys = {r.key() for r in parse_flask(flask, "app.py")}
    assert "GET /items/<int:id>" in flask_keys
    assert "POST /items/<int:id>" in flask_keys
    assert parse_flask(fastapi, "main.py") == []


def test_gin_and_spring():
    go = 'r.GET("/v1/docs", handler)\nr.POST("/v1/docs", auth, create)'
    java = '@GetMapping("/health")\npublic String health() { return "ok"; }\n@PostMapping("/files")\npublic void up() {}'
    assert "GET /v1/docs" in {r.key() for r in parse_gin(go, "main.go")}
    keys = {r.key() for r in parse_spring(java, "App.java")}
    assert "GET /health" in keys
    assert "POST /files" in keys


def test_parse_tree_mixed_languages():
    model = parse_tree(
        {
            "src/index.js": "app.get('/api/me', requireUser, me);",
            "urls.py": "urlpatterns = [path('admin/', admin_view)]",
        },
        app_id="mix",
    )
    keys = {r.key() for r in model.routes}
    assert "GET /api/me" in keys
    assert "GET /admin/" in keys


def test_testplan_schema_version_default():
    plan = TestPlan(strategy="cad_d", parent_ref="a", child_ref="b")
    assert plan.schema_version == SCHEMA_VERSION == "1.0.0"
    dumped = plan.model_dump()
    assert dumped["schema_version"] == "1.0.0"
    assert "schema_id" in dumped
