from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set
import os
import re

from .audit_helpers import _safe_run
from .config import CONFIG
from .document_model import Doc
from .knowledge_base import _SNAPSHOT_RE
from .path_helpers import file_mode, is_group_readable, is_group_writable, is_world_readable, is_world_writable, mode_str
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# SNAPSHOT / BACKUP + FILE PERMISSIONS + DIRECTORY EXPANSION
# ═══════════════════════════════════════════════════════════════


def check_backup_dir(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not CONFIG.get("check_backups", True):
        return out
    root = d.path
    m = file_mode(root)
    snaps: List[Path] = []
    encrypted: Set[str] = set()
    n = 0
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in ("member",)]
        for fn in files:
            n += 1
            if n > 5000:
                break
            fp = Path(dirpath) / fn
            low = fn.lower()
            if low.endswith((".gpg", ".age", ".enc", ".asc", ".kms")):
                encrypted.add(re.sub(r"\.(gpg|age|enc|asc|kms)$", "", low))
                continue
            if _SNAPSHOT_RE.match(fn) or (low.endswith(".db") and "etcd" in str(root).lower()):
                snaps.append(fp)
    any_snap = bool(snaps)
    if m is not None and any_snap and (m & 0o005 or m & 0o020):
        out.append(finding("OEX-086", file=d.display, evidence=d.display + " mode " + mode_str(root)))
    plain: List[Path] = []
    for fp in snaps[:200]:
        disp = d.ctx.display(fp)
        if is_world_readable(fp):
            out.append(finding("OEX-084", file=disp, evidence="mode " + mode_str(fp)))
        elif is_group_readable(fp):
            out.append(finding("OEX-085", file=disp, evidence="mode " + mode_str(fp)))
        if fp.name.lower() not in encrypted:
            plain.append(fp)
    if plain:
        out.append(finding("OEX-088", file=d.display,
                           evidence=str(len(plain)) + " plain snapshot(s), e.g. " + plain[0].name))
    d.data["snapshots"] = len(snaps)
    return out

def backup_summary(d: Doc) -> Dict[str, Any]:
    return {"role": "snapshot directory", "dir_mode": mode_str(d.path),
            "snapshots": str(d.data.get("snapshots", 0))}

def audit_backup(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    _safe_run(ff, lambda: check_backup_dir(d), d.display)
    return ff

# ═══════════════════════════════════════════════════════════════
# FILE PERMISSIONS (the audited file itself)
# ═══════════════════════════════════════════════════════════════
def check_perms(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True) or d.kind == "backup" or not d.path.is_file():
        return out
    p = d.path
    if is_world_writable(p) or is_group_writable(p):
        out.append(finding("OEX-096", file=d.display, evidence="mode " + mode_str(p),
                           severity="high" if is_world_writable(p) else "medium"))
    if d.secrets_inline and is_world_readable(p) and d.kind != "encryption":
        out.append(finding("OEX-095", file=d.display, evidence="mode " + mode_str(p) + ", holds inline credentials"))
    return out

# ═══════════════════════════════════════════════════════════════
# DIRECTORY EXPANSION (name-based classification)
# ═══════════════════════════════════════════════════════════════
_ETCD_FILE_RE = re.compile(r"^(etcd(\.conf)?\.(ya?ml|json)|etcd\.conf|etcd\.env|etcd(@[^.]*)?\.service|etcd)$", re.I)

def classify_path(p: Path) -> Optional[str]:
    name = p.name.lower()
    parent = str(p.parent).lower().replace("\\", "/")
    if _ETCD_FILE_RE.match(name):
        if name == "etcd" and not re.search(r"/(default|sysconfig|conf\.d)$", parent):
            return None
        return "member"
    if name in ("etcd.yaml", "etcd.yml") or (name.endswith((".yaml", ".yml")) and "manifests" in parent
                                             and name.startswith(("etcd", "kube-apiserver"))):
        return "auto"
    if re.search(r"(encryption|encryption-config|encryption-provider)", name) and name.endswith((".yaml", ".yml",
                                                                                                ".json")):
        return "encryption"
    if re.search(r"etcdctl|etcd[-_](auth|rbac|roles?|users?)", name) and name.endswith((".txt", ".out", ".log")):
        return "auth"
    return None

# ═══════════════════════════════════════════════════════════════
