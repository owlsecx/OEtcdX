from __future__ import annotations

from typing import Any, Dict, List

from .audit_helpers import _safe_run
from .document_model import Doc
from .encryption_checks import check_encryption
from .member_checks import check_hygiene, check_secrets, check_tls_file_list
from .value_helpers import addr_list, is_network, is_reference, parse_url

# ═══════════════════════════════════════════════════════════════
# kube-apiserver → etcd link
# ═══════════════════════════════════════════════════════════════


def check_apiserver(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    epc = d.get("encryption-provider-config")
    if not epc:
        out.append(d.f("OEX-052", None, "--encryption-provider-config not set"))
    elif isinstance(epc, str) and not is_reference(epc):
        rp = d.ctx.real(epc, d.path.parent)
        if rp.is_file():
            sub = Doc(rp, d.ctx, "encryption").load()
            for f in check_encryption(sub):
                if f["rule"] in ("OEX-050", "OEX-051", "OEX-055"):
                    f["evidence"] = f["evidence"] + " (via --encryption-provider-config)"
                    out.append(f)
            d.secrets_inline.extend(sub.secrets_inline)
    es = addr_list(d.get("etcd-servers"))
    plain = [u for u in es if u.lower().startswith("http://") and is_network(parse_url(u)[1])]
    if plain:
        out.append(d.f("OEX-059", "etcd-servers", "--etcd-servers=" + ",".join(plain)))
    miss = [k for k in ("etcd-cafile", "etcd-certfile", "etcd-keyfile") if not d.get(k)]
    if es and miss and not plain:
        out.append(d.f("OEX-060", "etcd-servers", "missing --" + ", --".join(miss)))
    refs = [(k, d.get(k), "key" if k.endswith("keyfile") else "cert") for k in
            ("etcd-cafile", "etcd-certfile", "etcd-keyfile") if d.get(k)]
    out.extend(check_tls_file_list(d, refs))
    return out

def apiserver_summary(d: Doc) -> Dict[str, Any]:
    return {"role": "kube-apiserver (etcd client)",
            "etcd_servers": ",".join(addr_list(d.get("etcd-servers")))[:70] or "-",
            "encryption_cfg": str(d.get("encryption-provider-config") or "none"),
            "etcd_mtls": str(all(d.get(k) for k in ("etcd-cafile", "etcd-certfile", "etcd-keyfile")))}

def audit_apiserver(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    _safe_run(ff, lambda: check_apiserver(d), d.display)
    _safe_run(ff, lambda: check_secrets(d), d.display)
    _safe_run(ff, lambda: check_hygiene(d), d.display)
    return ff
