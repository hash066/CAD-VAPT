"""CAD-VAPT product API: change-aware security test selection.

Companies integrate this on a parent/child revision (PR, deploy, agent patch).
It does not replace a full pentest. It selects which security tests to run.

    from cad_vapt import select_security_tests

Research oracles (pytest labels, ZAP) stay in `pipeline/`. This package is the
stable import surface.
"""

from cad_vapt.api import retest_from_plan, run_selected, select_from_dirs, select_from_git, validate_testplan
from pipeline.schemas import SCHEMA_ID, SCHEMA_VERSION
from pipeline.selector import STRATEGIES, select as select_security_tests

__all__ = [
    "select_security_tests",
    "select_from_dirs",
    "select_from_git",
    "validate_testplan",
    "run_selected",
    "retest_from_plan",
    "STRATEGIES",
    "SCHEMA_VERSION",
    "SCHEMA_ID",
    "__version__",
]
__version__ = "0.3.0"
