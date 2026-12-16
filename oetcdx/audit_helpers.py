from __future__ import annotations

from typing import Any, Dict, List

from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# AUDIT HELPERS  (_safe_run wrapper)
# ═══════════════════════════════════════════════════════════════


def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> None:
    try:
        ff.extend(fn())
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OEX-104", file=display, evidence=type(e).__name__ + ": " + str(e)))
