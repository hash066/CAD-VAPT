"""B6: competitor LLM-diff review mapped to property tests.

Never ground truth / labels. ECC security-review is not used as labels
(ECC remains an experimental factor only, elsewhere).

Live HTTP is opt-in via CAD_VAPT_B6_LIVE=1 so a leaked .env key is not called
by default. Without a key (or without live opt-in), skipped=true.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any

from pipeline.paths import posix
from pipeline.schemas import ChangeSet

# Keyword → property-test kind (same names as configs/security_context.json).
_KIND_HINTS = (
    ("authz", ("idor", "authz", "owner", "authorization", "broken access")),
    ("auth", ("unauth", "jwt", "login", "authentication", "anonymous")),
    ("upload", ("upload", "filename", "content-type", "multipart")),
    ("injection", ("injection", "sqli", "sql", "xss", "command injection")),
    ("secrets", ("secret", "api key", "password", "token leak")),
)


@dataclass
class LlmReview:
    skipped: bool
    reason: str
    findings: list[dict[str, Any]] = field(default_factory=list)
    ground_truth: bool = False  # always False — competitor only


def _env_key() -> str:
    return (
        os.environ.get("CAD_VAPT_B6_API_KEY", "").strip()
        or os.environ.get("OPENAI_API_KEY", "").strip()
        or os.environ.get("NEBIUS_API_KEY", "").strip()
    )


def review_diff(
    changeset: ChangeSet,
    *,
    child_files: dict[str, str] | None = None,
    stub_findings: list[dict[str, Any]] | None = None,
    live: bool | None = None,
) -> LlmReview:
    """Return a review object. Offline stub if stub_findings is provided."""
    if stub_findings is not None:
        return LlmReview(
            skipped=False,
            reason="offline_stub (not ground truth; not ECC)",
            findings=list(stub_findings),
            ground_truth=False,
        )
    live_flag = os.environ.get("CAD_VAPT_B6_LIVE", "").strip().lower() in {"1", "true", "yes"} if live is None else live
    key = _env_key()
    if not key:
        return LlmReview(
            skipped=True,
            reason="no API key; B6 skipped (competitor only, not labels)",
            findings=[],
            ground_truth=False,
        )
    if not live_flag:
        return LlmReview(
            skipped=True,
            reason="B6 live HTTP disabled (CAD_VAPT_B6_LIVE not set); skipped so leaked keys are not used",
            findings=[],
            ground_truth=False,
        )
    # Live path exists for operators with a rotated key; this harness does not
    # invent findings if the call is not wired. Record skip rather than fake HIT.
    return LlmReview(
        skipped=True,
        reason="B6 live client not implemented in this engineering slice; skipped (not fake findings)",
        findings=[],
        ground_truth=False,
    )


def map_findings_to_tests(
    review: LlmReview,
    property_tests: list[str],
    *,
    kind_map: dict[str, list[str]] | None = None,
    changeset: ChangeSet | None = None,
) -> tuple[list[str], list[str]]:
    """Map review findings onto existing property tests. Not labels."""
    if review.skipped:
        return [], [f"b6_skipped: {review.reason}"]
    kind_map = kind_map or {
        "auth": ["tests/property/test_unauth.py"],
        "authz": ["tests/property/test_idor.py"],
        "upload": ["tests/property/test_upload.py"],
        "injection": ["tests/property/test_injection.py"],
        "secrets": ["tests/property/test_no_secrets.py"],
    }
    avail = [posix(t) for t in property_tests]
    chosen: list[str] = []
    reasons: list[str] = ["B6 LLM-diff review mapped to tests (competitor; not ground truth; not ECC labels)"]
    for finding in review.findings:
        blob = json.dumps(finding, ensure_ascii=False).lower()
        kinds: list[str] = []
        explicit = finding.get("tests") or finding.get("property_tests") or []
        for item in explicit:
            hit = _pick_test(str(item), avail, property_tests)
            if hit and hit not in chosen:
                chosen.append(hit)
                reasons.append(f"b6_mapped_explicit: {hit}")
        for kind, hints in _KIND_HINTS:
            if any(h in blob for h in hints):
                kinds.append(kind)
        files = finding.get("files") or finding.get("file") or []
        if isinstance(files, str):
            files = [files]
        if changeset is not None:
            files = list(files) + list(changeset.files)
        file_blob = " ".join(posix(str(f)).lower() for f in files)
        if re.search(r"auth|security|deps|jwt|policy", file_blob):
            kinds.extend(["auth", "authz"])
        if re.search(r"upload|file", file_blob):
            kinds.append("upload")
        for kind in dict.fromkeys(kinds):
            for cand in kind_map.get(kind, []):
                hit = _pick_test(cand, avail, property_tests)
                if hit and hit not in chosen:
                    chosen.append(hit)
                    reasons.append(f"b6_mapped_kind:{kind}: {hit}")
    return chosen, reasons


def _pick_test(name: str, avail_posix: list[str], property_tests: list[str]) -> str | None:
    want = posix(name)
    for test, ap in zip(property_tests, avail_posix):
        if want == ap or want.endswith("/" + ap) or ap.endswith("/" + want) or want.endswith(Path_name(ap)):
            return test
    return None


def Path_name(p: str) -> str:
    return posix(p).rsplit("/", 1)[-1]
