"""A4 is a frozen hold-out. Selector method work uses A1–A3 only.

B1–B3 / CAD A–D parameters must not be fit on A4 code, tests, human fixtures,
or agent A4 trajectories. Running A4 as a frozen evaluation after freeze is OK
when it does not write selector weights (this repo has no learned weights).
"""

from __future__ import annotations

from pathlib import Path

TUNING_APPS = ("a1", "a2", "a3")
HOLD_OUT_APP = "a4"
KNOWN_APPS = ("a1", "a2", "a3", "a4")
DEFAULT_APPS_CLI = "a1,a2,a3"
FREEZE_REL = Path("data") / "runs" / "A4_HOLD_OUT_FREEZE.json"


class HoldOutTuningError(ValueError):
    """Raised when A4 is requested as a tuning / threshold-fit set."""


def parse_apps_arg(raw: str | None) -> list[str]:
    if not raw or not str(raw).strip():
        return list(TUNING_APPS)
    parts = [p.strip().lower() for p in str(raw).split(",") if p.strip()]
    if parts == ["all"]:
        return list(TUNING_APPS)
    return parts


def resolve_apps(
    apps: list[str] | None,
    *,
    include_holdout: bool = False,
    purpose: str = "eval",
) -> list[str]:
    """purpose=tuning refuses A4; purpose=holdout_eval or eval may include A4."""
    requested = list(apps) if apps else list(TUNING_APPS)
    requested = [a.lower().strip() for a in requested]
    if include_holdout and HOLD_OUT_APP not in requested:
        requested.append(HOLD_OUT_APP)
    purpose = (purpose or "eval").lower().strip()
    if purpose in {"tuning", "fit", "debug"} and HOLD_OUT_APP in requested:
        raise HoldOutTuningError(
            "A4 is frozen hold-out: do not fit B1–B3/CAD parameters on A4. "
            "Default --apps a1,a2,a3 for tuning; --include-holdout only for the "
            "final frozen evaluation (no selector-weight write-back)."
        )
    return requested


def skip_if_tuning_holdout(app: str, *, purpose: str) -> str | None:
    if (purpose or "").lower().strip() in {"tuning", "fit", "debug"} and app.lower().strip() == HOLD_OUT_APP:
        return (
            "A4 skipped for tuning: frozen hold-out "
            "(data/runs/A4_HOLD_OUT_FREEZE.json). Run A4 only as a frozen evaluation "
            "that does not write selector weights."
        )
    return None
