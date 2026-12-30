"""Print the company-facing fields of a TestPlan JSON file."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main() -> int:
    path = Path(sys.argv[1])
    plan = json.loads(path.read_text(encoding="utf-8"))
    print("schema_version:", plan.get("schema_version"))
    print("strategy:", plan.get("strategy"))
    print("property_tests:")
    for item in plan.get("property_tests") or []:
        print(" ", item)
    print("routes:")
    for route in plan.get("routes") or []:
        print(" ", route.get("method"), route.get("path"))
    reasons = plan.get("reasons") or []
    if reasons:
        print("reasons:")
        for reason in reasons:
            print(" ", reason)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
