"""CAD-VAPT product API: change-aware security test selection.

Companies integrate this on a parent/child revision (PR, deploy, agent patch).
It does not replace a full pentest. It selects which security tests to run.

    from cad_vapt import select_security_tests

Research oracles (pytest labels, ZAP) stay in `pipeline/`. This package is the
stable import surface.
"""

from pipeline.selector import STRATEGIES, select as select_security_tests

__all__ = ["select_security_tests", "STRATEGIES", "__version__"]
__version__ = "0.1.0"
