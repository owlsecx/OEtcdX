from __future__ import annotations

from typing import Any, Dict, List, Tuple
import base64
import binascii

from .audit_helpers import _safe_run
from .config import CONFIG
from .document_model import Doc
from .member_checks import check_hygiene
from .path_helpers import is_group_readable, is_world_readable, mode_str
from .rule_catalogue import finding
from .value_helpers import entropy_bits, is_reference, mask_secret

# ═══════════════════════════════════════════════════════════════
# ENCRYPTION AT REST — Kubernetes EncryptionConfiguration
# ═══════════════════════════════════════════════════════════════


_PROVIDER_KEYLEN: Dict[str, Tuple[int, ...]] = {"aescbc": (16, 24, 32), "aesgcm": (16, 24, 32), "secretbox": (32,)}

def _enc_resources(doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    res = doc.get("resources") or []
    return [r for r in res if isinstance(r, dict)] if isinstance(res, list) else []

def check_encryption(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    doc = next((x for x in d.yaml_docs if isinstance(x, dict) and
                str(x.get("kind", "")).startswith("EncryptionConfig")), None)
    if doc is None:
        out.append(finding("OEX-100", file=d.display, evidence="no EncryptionConfiguration document"))
        return out
    covered = False
    for ri, r in enumerate(_enc_resources(doc)):
        names = [str(x) for x in (r.get("resources") or [])] if isinstance(r.get("resources"), list) else []
        provs = r.get("providers") or []
        provs = provs if isinstance(provs, list) else []
        rpath = "resources[" + str(ri) + "]"
        if not any(n in ("secrets", "*.*", "*.") for n in names):
            continue
        covered = True
        first = provs[0] if provs and isinstance(provs[0], dict) else {}
        fname = next(iter(first), "") if first else ""
        ln = d.origin.get(rpath + ".providers[0]", d.origin.get(rpath, 0))
        if not fname or fname == "identity":
            out.append(finding("OEX-050", file=d.display, line=ln,
                               evidence="resources " + ",".join(names) + ": first provider = " + (fname or "none")))
        else:
            out.append(finding("OEX-057", file=d.display, line=ln, evidence="first provider = " + fname))
        for pi, p in enumerate(provs):
            if not isinstance(p, dict):
                continue
            for pname, pconf in p.items():
                pln = d.origin.get(rpath + ".providers[" + str(pi) + "]", ln)
                if pname == "aescbc":
                    out.append(finding("OEX-053", file=d.display, line=pln, evidence="provider aescbc"))
                if pname == "kms" and isinstance(pconf, dict) and str(pconf.get("apiVersion", "v1")) == "v1":
                    out.append(finding("OEX-056", file=d.display, line=pln,
                                       evidence="kms " + str(pconf.get("name", "")) + " apiVersion v1"))
                if pname in _PROVIDER_KEYLEN and isinstance(pconf, dict):
                    keys = pconf.get("keys") or []
                    keys = keys if isinstance(keys, list) else []
                    for k in keys:
                        if not isinstance(k, dict):
                            continue
                        sec = str(k.get("secret") or "")
                        if not sec or is_reference(sec):
                            continue
                        d.secrets_inline.append(sec)
                        reason = encryption_key_issue(sec, pname)
                        if reason:
                            out.append(finding("OEX-054", file=d.display, line=pln,
                                               evidence=pname + " key " + str(k.get("name", "?")) + ": " + reason +
                                               " (" + mask_secret(sec) + ")"))
    if not covered:
        out.append(finding("OEX-051", file=d.display, line=d.origin.get("resources", 0),
                           evidence="resources: " + ", ".join(
                               ",".join(str(x) for x in (r.get("resources") or [])) for r in _enc_resources(doc))[:80]
                           or "resources: none"))
    if CONFIG.get("check_perms", True) and d.path.exists() and (is_world_readable(d.path) or is_group_readable(d.path)):
        out.append(finding("OEX-055", file=d.display, evidence="mode " + mode_str(d.path)))
    return out

def encryption_summary(d: Doc) -> Dict[str, Any]:
    doc = next((x for x in d.yaml_docs if isinstance(x, dict)), {})
    rows = []
    for r in _enc_resources(doc):
        provs = r.get("providers") or []
        names = [next(iter(p), "?") for p in provs if isinstance(p, dict)] if isinstance(provs, list) else []
        rows.append(",".join(str(x) for x in (r.get("resources") or [])) + "→" + ">".join(names))
    return {"role": "EncryptionConfiguration", "apiVersion": str(doc.get("apiVersion", "-")),
            "resources": "; ".join(rows)[:90] or "-"}

def audit_encryption(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    _safe_run(ff, lambda: check_encryption(d), d.display)
    _safe_run(ff, lambda: check_hygiene(d), d.display)
    return ff


def encryption_key_issue(sec: str, provider: str = "aesgcm") -> str:
    try:
        raw = base64.b64decode(sec.strip(), validate=True)
    except (binascii.Error, ValueError):
        return "not valid base64"
    if len(raw) not in _PROVIDER_KEYLEN.get(provider, (32,)):
        return "decodes to " + str(len(raw)) + " bytes (need 32)"
    if len(set(raw)) < 8 or entropy_bits(raw) < len(raw) * 3:
        return "very low entropy"
    return ""
