from __future__ import annotations

from typing import Any, Dict, List
import re

from .audit_helpers import _safe_run
from .document_model import Doc
from .etcdctl_parser import _perm_covers, _perm_is_full
from .knowledge_base import _DEFAULT_USER_NAMES
from .member_checks import check_hygiene
from .rule_catalogue import finding
from .value_helpers import mask_in_text

# ═══════════════════════════════════════════════════════════════
# etcdctl EXPORT CHECKS — authentication & RBAC
# ═══════════════════════════════════════════════════════════════


def check_rbac(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    a = d.auth
    users: Dict[str, Any] = a.get("users", {})
    roles: Dict[str, Any] = a.get("roles", {})
    ln = a.get("auth_ln", 0)
    if a.get("auth") is False:
        out.append(finding("OEX-030", file=d.display, line=ln, evidence="Authentication Status: false"))
        if users or roles:
            out.append(finding("OEX-044", file=d.display, line=ln,
                               evidence=str(len(users)) + " user(s), " + str(len(roles)) + " role(s) defined"))
    elif a.get("auth") is True:
        out.append(finding("OEX-041", file=d.display, line=ln,
                           evidence="Authentication Status: true" +
                           (", AuthRevision " + str(a["auth_rev"]) if a.get("auth_rev") is not None else "")))
    for u, uln in a.get("nopass", {}).items():
        if u == "root" or "root" in users.get(u, {}).get("roles", []):
            out.append(finding("OEX-033", file=d.display, line=uln, evidence="user " + u + ": no password"))
    for rname, r in roles.items():
        rln = r.get("ln", 0)
        full_w = [k for k in r.get("write", []) if _perm_is_full(k)]
        full_r = [k for k in r.get("read", []) if _perm_is_full(k)]
        if rname == "guest" and full_w:
            out.append(finding("OEX-034", file=d.display, line=rln,
                               evidence="role guest: readwrite " + full_w[0] + (" (read too)" if full_r else "")))
        elif rname == "guest" and (r.get("write") or full_r):
            out.append(finding("OEX-034", file=d.display, line=rln, severity="high",
                               title="guest role has permissions (anonymous access)",
                               evidence="role guest: read " + ",".join(r.get("read", [])[:2]) +
                               " write " + ",".join(r.get("write", [])[:2])))
        elif rname != "root" and full_w:
            out.append(finding("OEX-035", file=d.display, line=rln, evidence="role " + rname + ": write " + full_w[0]))
        if rname != "root" and not full_w and any(_perm_covers(k, "/registry") for k in r.get("write", [])):
            out.append(finding("OEX-039", file=d.display, line=rln,
                               evidence="role " + rname + ": write " + [k for k in r["write"]
                                                                       if _perm_covers(k, "/registry")][0]))
    root_users = [u for u, x in users.items() if "root" in x.get("roles", []) and u != "root"]
    if len(root_users) >= 1:
        out.append(finding("OEX-036", file=d.display, line=users[root_users[0]].get("ln", 0),
                           evidence="root role also granted to: " + ", ".join(sorted(root_users)[:5])))
    dflt = sorted(u for u in users if u.lower() in _DEFAULT_USER_NAMES and u != "root")
    if dflt:
        out.append(finding("OEX-040", file=d.display, line=users[dflt[0]].get("ln", 0), evidence=", ".join(dflt)))
    for u, x in sorted(users.items()):
        if not x.get("roles") and not x.get("listed_only") and u != "root":
            out.append(finding("OEX-045", file=d.display, line=x.get("ln", 0), evidence="user " + u))
    if a.get("auth") is None and not users and not roles:
        out.append(finding("OEX-100", file=d.display, evidence="no recognisable etcdctl output"))
    # passwords typed on etcdctl command lines in the export
    for m in re.finditer(r"--(?:user|password)[= ]([^\s:]+)(?::(\S+))?", d.text):
        pw = m.group(2) if m.group(2) is not None else (m.group(1) if "password" in m.group(0) else "")
        if pw:
            d.secrets_inline.append(pw)
            ln2 = d.text.count("\n", 0, m.start()) + 1
            out.append(finding("OEX-042", file=d.display, line=ln2, evidence=mask_in_text(m.group(0))))
    return out

def auth_summary(d: Doc) -> Dict[str, Any]:
    a = d.auth
    return {
        "role": "etcdctl export",
        "auth": {True: "enabled", False: "disabled", None: "unknown"}[a.get("auth")],
        "users": ",".join(sorted(a.get("users", {})))[:70] or "-",
        "roles": ",".join(sorted(a.get("roles", {})))[:70] or "-",
        "no_password": ",".join(sorted(a.get("nopass", {}))) or "-",
    }

def audit_auth(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    _safe_run(ff, lambda: check_rbac(d), d.display)
    _safe_run(ff, lambda: check_hygiene(d), d.display)
    return ff
