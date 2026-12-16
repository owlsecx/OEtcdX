from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import time

from .identity_constants import __version__
from .audit_helpers import _safe_run
from .colour_design_system import C
from .document_model import Doc
from .encryption_checks import audit_encryption, encryption_summary
from .etcdctl_checks import audit_auth, auth_summary
from .finding_model import KINDS, SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .kube_link import apiserver_summary, audit_apiserver
from .member_checks import audit_member, check_hygiene, member_summary
from .path_helpers import Ctx
from .rule_catalogue import finding
from .storage_perms import audit_backup, backup_summary, check_perms, classify_path
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# AUDIT ORCHESTRATION & SCORING
# ═══════════════════════════════════════════════════════════════


def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        n = per_rule.get(f["rule"], 0)          # diminishing returns for repeats of a rule
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"], f["file"], f["line"]))


_AUDITORS: Dict[str, Tuple[Any, Any]] = {
    "member":     (audit_member, member_summary),
    "auth":       (audit_auth, auth_summary),
    "encryption": (audit_encryption, encryption_summary),
    "apiserver":  (audit_apiserver, apiserver_summary),
    "backup":     (audit_backup, backup_summary),
}

def audit_doc(d: Doc) -> Dict[str, Any]:
    t0 = time.time()
    if not d.text and not d.read_error and d.kind != "backup":
        d.load()
    ff: List[Dict[str, Any]] = []
    summary: Dict[str, Any] = {}
    role = KINDS.get(d.kind, d.kind)
    if d.read_error:
        ff.append(finding("OEX-105", file=d.display, evidence=d.read_error))
    elif d.errors and not d.data and d.kind in ("member", "apiserver"):
        ff.extend(check_hygiene(d))
    else:
        fn, sfn = _AUDITORS.get(d.kind, _AUDITORS["member"])
        ff.extend(fn(d))
        try:
            summary = sfn(d)
            role = summary.get("role", role)
        except Exception as e:
            ff.append(finding("OEX-104", file=d.display, evidence=type(e).__name__ + ": " + str(e)))
        _safe_run(ff, lambda: check_perms(d), d.display)
        ff.append(finding("OEX-103", file=d.display,
                          evidence=role + (", " + str(len(d.data)) + " option(s)" if d.kind in ("member", "apiserver")
                                           else "")))
    ff = sort_findings(dedupe(ff))
    return {
        "target": d.display, "path": str(d.path), "kind": d.kind, "role": role, "summary": summary,
        "findings": ff, "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }

def audit_targets(targets: List[Tuple[Path, Optional[str]]], ctx: Ctx) -> Dict[str, Any]:
    """targets: (path, forced kind or None for auto-detection)."""
    reports: List[Dict[str, Any]] = []
    for p, kind in targets:
        if p.is_dir() and kind != "backup":
            subs = [x for x in sorted(p.iterdir()) if x.is_file() and classify_path(x)]
            if subs:
                for x in subs:
                    k = classify_path(x)
                    reports.append(audit_doc(Doc(x, ctx, None if k == "auto" else k).load()))
                continue
            kind = "backup"
        reports.append(audit_doc(Doc(p, ctx, kind).load()))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OEtcdX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
