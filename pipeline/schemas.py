"""ChangeSet, Finding, and Delta models aligned with CAD-VAPT_Research_Validation.md §7.3 / §8.2."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class DiffStats(BaseModel):
    files: int = 0
    loc_added: int = 0
    loc_deleted: int = 0
    routes_added: int = 0
    routes_modified: int = 0
    routes_removed: int = 0
    deps_changed: bool = False


class Hunk(BaseModel):
    file: str
    old_start: int = 0
    old_count: int = 0
    new_start: int = 0
    new_count: int = 0
    header: str = ""


class ChangeSet(BaseModel):
    parent_sha: str
    child_sha: str
    files: list[str] = Field(default_factory=list)
    hunks: list[Hunk] = Field(default_factory=list)
    functions: list[str] = Field(
        default_factory=list,
        description="Stub until tree-sitter language plugins (Week 8+).",
    )
    routes_touched: list[str] = Field(default_factory=list)
    lockfile_diff: str | None = None
    config_diff: str | None = None
    diff_stats: DiffStats = Field(default_factory=DiffStats)


class Finding(BaseModel):
    tool: str
    cwe: str
    route: str
    param: str | None = None
    evidence_hash: str
    severity: Literal["info", "low", "medium", "high", "critical"] = "medium"


class Delta(BaseModel):
    introduced: list[Finding] = Field(default_factory=list)
    fixed: list[Finding] = Field(default_factory=list)
    persisted: list[Finding] = Field(default_factory=list)
    reintroduced: list[Finding] = Field(default_factory=list)


class RouteEntry(BaseModel):
    """One HTTP route from static FastAPI parse or OpenAPI."""

    method: str
    path: str
    handler: str
    file: str
    auth_hint: str | None = None
    kinds: list[str] = Field(
        default_factory=list,
        description="Tags such as upload, download, list-file, protected, public.",
    )

    def key(self) -> str:
        return f"{self.method.upper()} {self.path}"


class AppModel(BaseModel):
    app_id: str = "unknown"
    source: Literal["ast", "import", "openapi", "mixed", "express", "gin", "spring"] = "ast"
    routes: list[RouteEntry] = Field(default_factory=list)

    def by_key(self) -> dict[str, RouteEntry]:
        return {route.key(): route for route in self.routes}


class ImpactSet(BaseModel):
    """Explainable mapping of a ChangeSet onto routes and property tests."""

    routes: list[str] = Field(default_factory=list, description="METHOD /path keys")
    property_tests: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)


class SelectedRoute(BaseModel):
    method: str
    path: str
    handler: str | None = None
    file: str | None = None
    auth_hint: str | None = None


StrategyName = Literal["b1", "b2", "b3", "cad_a", "cad_b", "cad_c", "cad_d", "b5", "b6"]

SCHEMA_VERSION = "1.0.0"
SCHEMA_ID = "https://github.com/hash066/CAD-VAPT/blob/master/docs/schema/cad-vapt-testplan.v1.schema.json"


class TestPlan(BaseModel):
    """Strategy plug-in output (B1–B3, B5–B6, CAD-A–D). Versioned for CI consumers."""

    __test__ = False
    schema_version: str = SCHEMA_VERSION
    schema_id: str = SCHEMA_ID
    strategy: StrategyName
    parent_ref: str
    child_ref: str
    property_tests: list[str] = Field(default_factory=list)
    routes: list[SelectedRoute] = Field(default_factory=list)
    zap_include_urls: list[str] = Field(default_factory=list)
    semgrep_targets: list[str] = Field(default_factory=list)
    osv_enabled: bool = True
    reasons: list[str] = Field(default_factory=list)
    impact: ImpactSet | None = None


class TestDelta(BaseModel):
    """Parent vs child pytest outcomes (verifier). Maps onto Finding-shaped Delta."""

    introduced: list[str] = Field(
        default_factory=list,
        description="Passed on parent, failed on child (regression candidates).",
    )
    fixed: list[str] = Field(
        default_factory=list,
        description="Failed on parent, passed on child.",
    )
    persisted_fail: list[str] = Field(default_factory=list)
    persisted_pass: list[str] = Field(default_factory=list)


class VersionHistory(BaseModel):
    """Stored outcomes for one app version id (CAD-D input)."""

    version_id: str
    failed_tests: list[str] = Field(default_factory=list)
    passed_tests: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    verified_fixed: list[str] = Field(
        default_factory=list,
        description="Tests that failed on an earlier version and passed later (verifier).",
    )
    components: list[str] = Field(
        default_factory=list,
        description="Impacted route keys or files associated with these outcomes.",
    )


class TransitionRecord(BaseModel):
    """Ground-truth row shape from §7.3; filled by later labelling, not this skeleton."""

    transition_id: str
    app_id: str
    agent_id: str | None = None
    model_version: str | None = None
    prompt_id: str | None = None
    change_category: list[str] = Field(default_factory=list)
    parent_version_sha: str
    child_version_sha: str
    diff_stats: DiffStats = Field(default_factory=DiffStats)
    oracle_findings_parent: list[Finding] = Field(default_factory=list)
    oracle_findings_child: list[Finding] = Field(default_factory=list)
