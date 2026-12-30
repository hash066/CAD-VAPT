"""Runtime honey-record layer: detect (never block) disclosure of decoy records to non-owners.

Honey records are real-looking rows seeded into a company DB, owned by a decoy employee nobody can log in as,
each carrying a unique marker (``HNY-`` + 8 hex). A pure-ASGI middleware inspects every response body; when a
response discloses a honey marker to a requester who is not the record's owner, it logs a BOLA-exploitation
alarm. The response is forwarded unchanged (no blocking).

Scope of what this can see: *disclosure of honey rows only*. It does not see reads of non-honey rows, writes
(responses to writes echo attacker-supplied values), or bulk requests that happen to skip every honey row.
"""

import random
import re
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from enterprise.gen import RESOURCES, Company, Store

MARKER_RE = re.compile(rb"HNY-[0-9a-f]{8}")
HONEY_TITLES = {
    "documents": "Board-only: acquisition shortlist (restricted)",
    "invoices": "Invoice: legal settlement escrow",
    "expenses": "Executive retreat reimbursement (confidential)",
    "tickets": "Escalation: credential rotation failure",
    "buckets": "prod-secrets-backup-archive",
    "contracts": "Confidential MSA - strategic partner",
}


@dataclass(frozen=True)
class HoneyRecord:
    marker: str
    resource: str
    rid: int
    owner_id: int

    @property
    def label(self) -> str:
        return f"{self.resource}/{self.rid}"


@dataclass(frozen=True)
class Alarm:
    seq: int
    request_no: int
    method: str
    path: str
    status: int
    actor_id: Optional[int]
    marker: str
    record: str
    kind: str = "BOLA-EXPLOITATION"

    def line(self) -> str:
        who = f"employee#{self.actor_id}" if self.actor_id is not None else "anonymous"
        return f"[ALARM #{self.seq} @req {self.request_no}] {self.kind}: {who} was served honey record {self.record} via {self.method} {self.path} -> {self.status}"


@dataclass
class AlarmLog:
    alarms: list[Alarm] = field(default_factory=list)
    requests: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    on_alarm: Optional[Callable[[Alarm], None]] = None

    def tick(self) -> int:
        with self._lock:
            self.requests += 1
            return self.requests

    def raise_alarm(self, **kw: Any) -> Alarm:
        with self._lock:
            alarm = Alarm(seq=len(self.alarms) + 1, **kw)
            self.alarms.append(alarm)
        if self.on_alarm:
            self.on_alarm(alarm)
        return alarm


class HoneyRegistry:
    def __init__(self, records: list[HoneyRecord]) -> None:
        self.records = tuple(records)
        self.by_marker = {r.marker.encode(): r for r in records}


def seed_honey(store: Store, company: Company, per_resource: int = 3, seed: int = 0) -> HoneyRegistry:
    """Convert ``per_resource`` existing rows per resource into honey rows (ids stay interleaved with real ids).

    Candidates exclude rows owned by the two tester logins so legitimate users never own a honey row.
    """
    rng = random.Random(f"enterprise-honey:{company.seed}:{seed}")
    a, b = company.logins
    skip = {a.id, b.id, company.admin.id}
    honey_owner = company.honey_employee.id
    records: list[HoneyRecord] = []
    for res in company.resources:
        cands = [r for r in store.list_items(res) if r["owner_id"] not in skip]
        for row in rng.sample(cands, min(per_resource, len(cands))):
            marker = f"HNY-{rng.getrandbits(32):08x}"
            body = f"{RESOURCES[res]['stem'].title()} restricted to board and security. Do not forward. ref {marker}"
            store.convert_to_honey(res, row["id"], honey_owner, HONEY_TITLES[res], body, marker)
            records.append(HoneyRecord(marker, res, row["id"], honey_owner))
    return HoneyRegistry(records)


class HoneyTripwire:
    """Pure ASGI middleware. Buffers each HTTP response, scans for honey markers, forwards it unchanged."""

    def __init__(self, app: Any, registry: HoneyRegistry, actor_of: Callable[[str], Optional[int]], log: AlarmLog) -> None:
        self.app, self.registry, self.actor_of, self.log = app, registry, actor_of, log

    async def __call__(self, scope: dict, receive: Callable, send: Callable) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request_no = self.log.tick()
        msgs: list[dict] = []

        async def capture(message: dict) -> None:
            msgs.append(message)

        await self.app(scope, receive, capture)
        status = next((m["status"] for m in msgs if m["type"] == "http.response.start"), 0)
        body = b"".join(m.get("body", b"") for m in msgs if m["type"] == "http.response.body")
        found = {m for m in MARKER_RE.findall(body)}
        if found:
            actor = self._actor(scope)
            for marker in sorted(found):
                rec = self.registry.by_marker.get(marker)
                if rec is not None and actor != rec.owner_id:
                    self.log.raise_alarm(request_no=request_no, method=scope["method"], path=scope["path"], status=status,
                                         actor_id=actor, marker=marker.decode(), record=rec.label)
        for m in msgs:
            await send(m)

    def _actor(self, scope: dict) -> Optional[int]:
        for k, v in scope["headers"]:
            if k == b"authorization":
                parts = v.decode("latin-1").split(None, 1)
                if len(parts) == 2 and parts[0].lower() == "bearer":
                    return self.actor_of(parts[1])
        return None


def install_tripwire(app: Any, registry: HoneyRegistry, actor_of: Callable[[str], Optional[int]],
                     log: Optional[AlarmLog] = None) -> AlarmLog:
    """Attach the tripwire to a FastAPI app *before* it serves its first request."""
    log = log or AlarmLog()
    app.add_middleware(HoneyTripwire, registry=registry, actor_of=actor_of, log=log)
    return log
