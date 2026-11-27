"""OpenAPI model: operations, resource kinds, and request synthesis.

The engine is black-box: everything it knows about the target comes from the
OpenAPI document plus a small scope file (identities, login recipe). This module
turns the document into

* ``Operation`` records (method, path template, parameters, request body);
* a *resource-kind graph*: which POST operation produces which kind of resource,
  and which path parameter refers to which kind (``{note_id}`` -> ``notes``);
* concrete request bodies that satisfy the schema while carrying a unique
  *canary marker* so later responses can be attributed to an owner.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

HTTP_METHODS = ("get", "post", "put", "patch", "delete")

PNG_1X1 = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc\xf8\x0f\x00"
    b"\x00\x01\x01\x00\x05\x18\xd8N\x00\x00\x00\x00IEND\xaeB`\x82"
)

# Enum values that would deliberately widen exposure of a canary. Canaries are
# created with least-exposure defaults so that any cross-principal access to
# them is unintended by construction.
_EXPOSING = re.compile(r"public|shared|everyone|all|global|open|world", re.I)
_PRIVATE = re.compile(r"private|owner|only|none|restricted|read|draft", re.I)
_USER_REF = re.compile(r"(^|_)(user|grantee|member|recipient|assignee|collaborator)(_id)?$|^username$", re.I)


@dataclass
class Param:
    name: str
    location: str  # path | query | header
    required: bool
    schema: dict[str, Any]


@dataclass
class Operation:
    method: str
    path: str
    params: list[Param]
    body_schema: dict[str, Any] | None
    content_type: str | None
    secured: bool
    op_id: str
    summary: str = ""

    @property
    def key(self) -> str:
        return f"{self.method.upper()} {self.path}"

    @property
    def path_params(self) -> list[str]:
        return re.findall(r"{([^}]+)}", self.path)

    @property
    def mutating(self) -> bool:
        return self.method in ("post", "put", "patch", "delete")

    @property
    def last_literal(self) -> str | None:
        segs = [s for s in self.path.strip("/").split("/") if s]
        return segs[-1] if segs and not segs[-1].startswith("{") else None


@dataclass
class Kind:
    """A resource kind, produced by a collection-create operation."""

    name: str
    producer: Operation
    parent_params: list[str] = field(default_factory=list)


def _plural_forms(stem: str) -> set[str]:
    forms = {stem, stem + "s", stem + "es"}
    if stem.endswith("y"):
        forms.add(stem[:-1] + "ies")
    return forms


class ApiModel:
    def __init__(self, doc: dict[str, Any], exclude: set[str] | None = None) -> None:
        self.doc = doc
        self.components = doc.get("components", {}).get("schemas", {})
        global_security = bool(doc.get("security"))
        self.operations: list[Operation] = []
        exclude = exclude or set()
        for path, item in (doc.get("paths") or {}).items():
            shared = item.get("parameters", [])
            for method in HTTP_METHODS:
                raw = item.get(method)
                if raw is None:
                    continue
                key = f"{method.upper()} {path}"
                if key in exclude:
                    continue
                params = []
                for p in list(shared) + list(raw.get("parameters", [])):
                    p = self.deref(p)
                    params.append(
                        Param(p["name"], p.get("in", "query"), bool(p.get("required")), self.deref(p.get("schema", {})))
                    )
                body_schema, ctype = None, None
                content = (raw.get("requestBody") or {}).get("content") or {}
                for candidate in ("application/json", "multipart/form-data", "application/x-www-form-urlencoded"):
                    if candidate in content:
                        ctype = candidate
                        body_schema = self.deref(content[candidate].get("schema", {}))
                        break
                secured = bool(raw.get("security", doc.get("security") if global_security else None))
                self.operations.append(
                    Operation(method, path, params, body_schema, ctype, secured, raw.get("operationId", key), raw.get("summary", ""))
                )
        self.kinds = self._infer_kinds()
        self.param_kind = self._bind_params()

    # ------------------------------------------------------------------ schema
    def deref(self, node: Any) -> Any:
        seen = 0
        while isinstance(node, dict) and "$ref" in node and seen < 20:
            name = node["$ref"].rsplit("/", 1)[-1]
            node = self.components.get(name, {})
            seen += 1
        return node

    # ------------------------------------------------------------ kind graph
    def _infer_kinds(self) -> dict[str, Kind]:
        kinds: dict[str, Kind] = {}
        for op in self.operations:
            if op.method != "post" or op.last_literal is None:
                continue
            name = op.last_literal
            # Keep the shallowest producer for a kind name.
            if name in kinds and len(kinds[name].producer.path) <= len(op.path):
                continue
            kinds[name] = Kind(name, op, op.path_params)
        return kinds

    def kind_for_param(self, op: Operation, param: str) -> str | None:
        stem = param[:-3] if param.endswith("_id") else param[:-2] if param.endswith("Id") else param
        if stem in ("", "id"):
            segs = [s for s in op.path.strip("/").split("/")]
            idx = segs.index("{" + param + "}")
            stem = segs[idx - 1] if idx > 0 else ""
            stem = stem[:-1] if stem.endswith("s") else stem
        for form in _plural_forms(stem.lower()):
            if form in self.kinds:
                return form
        return None

    def _bind_params(self) -> dict[tuple[str, str], str | None]:
        out: dict[tuple[str, str], str | None] = {}
        for op in self.operations:
            for p in op.path_params:
                out[(op.key, p)] = self.kind_for_param(op, p)
        return out

    def target_kind(self, op: Operation) -> str | None:
        """Kind of the object an operation acts on (last path parameter)."""
        params = op.path_params
        if not params:
            return None
        return self.param_kind.get((op.key, params[-1]))

    def reader_for(self, op: Operation) -> Operation | None:
        """GET on the same template: used to read state back as the owner."""
        for cand in self.operations:
            if cand.method == "get" and cand.path == op.path:
                return cand
        return None

    def child_lister_for(self, op: Operation) -> Operation | None:
        for cand in self.operations:
            if cand.method == "get" and cand.path == op.path and op.method == "post":
                return cand
        return None


# --------------------------------------------------------------- synthesis
class Synth:
    """Schema-driven value generation carrying a canary marker."""

    def __init__(self, model: ApiModel) -> None:
        self.model = model

    def value(self, schema: dict[str, Any], name: str, marker: str, ctx: dict[str, Any], depth: int = 0) -> Any:
        schema = self.model.deref(schema or {})
        if depth > 6:
            return None
        for combo in ("anyOf", "oneOf"):
            if combo in schema:
                options = [self.model.deref(s) for s in schema[combo]]
                options = [s for s in options if s.get("type") != "null"] or options
                return self.value(options[0], name, marker, ctx, depth + 1)
        if "allOf" in schema:
            merged: dict[str, Any] = {}
            for part in schema["allOf"]:
                merged.update(self.model.deref(part))
            return self.value(merged, name, marker, ctx, depth + 1)
        if "enum" in schema:
            values = list(schema["enum"])
            safe = [v for v in values if isinstance(v, str) and _PRIVATE.search(v)]
            rest = [v for v in values if not (isinstance(v, str) and _EXPOSING.search(v))]
            return (safe or rest or values)[0]
        if "default" in schema and schema["default"] is not None and not isinstance(schema["default"], bool):
            if not (isinstance(schema["default"], str) and _EXPOSING.search(schema["default"])):
                return schema["default"]
        typ = schema.get("type")
        if typ is None and "properties" in schema:
            typ = "object"
        if _USER_REF.search(name) and ctx.get("user_ref"):
            ref = ctx["user_ref"]
            return ref.get("username") if typ == "string" and "username" in name.lower() else ref.get("id", ref.get("username"))
        if typ == "string":
            fmt = schema.get("format", "")
            if fmt == "binary":
                return (f"{marker}.png", PNG_1X1 + marker.encode(), "image/png")
            if fmt == "email":
                return f"{marker}@example.test"
            if fmt == "date-time":
                return datetime.now(timezone.utc).isoformat()
            if fmt == "date":
                return datetime.now(timezone.utc).date().isoformat()
            if name.lower().endswith("currency"):
                return "USD"
            if schema.get("pattern"):
                picked = _from_pattern(schema["pattern"], marker)
                if picked is not None:
                    return picked
            text = marker
            lo, hi = schema.get("minLength", 0), schema.get("maxLength", 200)
            if len(text) < lo:
                text = text + "x" * (lo - len(text))
            return text[:hi] if hi >= len(marker) else text[:hi]
        if typ in ("integer", "number"):
            if name.endswith("_id") and ctx.get("ids", {}).get(name) is not None:
                return ctx["ids"][name]
            lo = schema.get("minimum", schema.get("exclusiveMinimum", 0))
            hi = schema.get("maximum")
            v = max(int(lo) + 1, 10) if name.lower() not in ("quantity", "qty", "count") else max(int(lo), 1)
            if hi is not None:
                v = min(v, int(hi))
            return v if typ == "integer" else float(v)
        if typ == "boolean":
            return False
        if typ == "array":
            n = schema.get("minItems", 0)
            return [self.value(schema.get("items", {}), name, marker, ctx, depth + 1) for _ in range(n)]
        if typ == "object":
            props = schema.get("properties", {})
            required = set(schema.get("required", []))
            out = {}
            for pname, pschema in props.items():
                if pname in required:
                    out[pname] = self.value(pschema, pname, marker, ctx, depth + 1)
            return out
        return marker

    def body(self, op: Operation, marker: str, ctx: dict[str, Any]) -> dict[str, Any]:
        """Return httpx request kwargs for the operation body."""
        if op.body_schema is None:
            return {}
        schema = self.model.deref(op.body_schema)
        if op.content_type == "application/json":
            return {"json": self.value(schema, "body", marker, ctx)}
        # multipart / urlencoded: fill required + all binary fields
        props = schema.get("properties", {})
        required = set(schema.get("required", []))
        files, data = {}, {}
        for pname, pschema in props.items():
            pschema = self.model.deref(pschema)
            binary = pschema.get("format") == "binary" or (
                pschema.get("type") == "array" and self.model.deref(pschema.get("items", {})).get("format") == "binary"
            )
            if binary:
                files[pname] = (f"{marker}.png", PNG_1X1 + marker.encode(), "image/png")
            elif pname in required:
                data[pname] = str(self.value(pschema, pname, marker, ctx))
        kwargs: dict[str, Any] = {}
        if files:
            kwargs["files"] = files
        if data:
            kwargs["data"] = data
        return kwargs

    def query(self, op: Operation, marker: str, ctx: dict[str, Any], search_term: str | None = None) -> dict[str, Any]:
        out = {}
        for p in op.params:
            if p.location != "query":
                continue
            is_text = self.model.deref(p.schema).get("type", "string") == "string"
            if search_term is not None and is_text and re.search(r"^(q|query|search|term|text|keyword|title)$", p.name, re.I):
                out[p.name] = search_term
            elif p.required:
                out[p.name] = self.value(p.schema, p.name, marker, ctx)
        return out


def _from_pattern(pattern: str, marker: str) -> str | None:
    """Pick a value for a regex-constrained string (common enum-like patterns)."""
    alts = re.fullmatch(r"\^?\(?(?:\?:)?([\w|\- ]+)\)?\$?", pattern)
    candidates: list[str] = []
    if alts:
        options = alts.group(1).split("|")
        options.sort(key=lambda v: (not _PRIVATE.search(v), bool(_EXPOSING.search(v))))
        candidates += options
    candidates += [marker, marker.lower(), "a", "1", "x" * 8]
    for c in candidates:
        try:
            if re.search(pattern, c):
                return c
        except re.error:
            return None
    return None


def find_id(payload: Any, param: str | None = None) -> Any:
    """Extract a created object's identifier from a response body."""
    if isinstance(payload, dict):
        for key in ([param] if param else []) + ["id", "uuid", "_id"]:
            if key and key in payload and isinstance(payload[key], (int, str)):
                return payload[key]
        for wrapper in ("data", "item", "result", "resource"):
            if isinstance(payload.get(wrapper), dict):
                return find_id(payload[wrapper], param)
    return None
