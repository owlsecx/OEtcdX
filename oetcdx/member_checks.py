from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import difflib
import os
import re

from .audit_helpers import _safe_run
from .config import CONFIG
from .document_model import Doc
from .knowledge_base import ETCD_FLAGS, _DB_FILE_RE, _SECRET_FLAG_RE, _SECURITY_FLAGS
from .path_helpers import file_mode, is_group_readable, is_group_writable, is_world_readable, is_world_writable, mode_str
from .rule_catalogue import finding
from .value_helpers import addr_list, duration_seconds, host_scope, is_network, is_reference, mask_secret, parse_url, tb, tls_version_weak, to_int, weak_ciphers

# ═══════════════════════════════════════════════════════════════
# MEMBER CHECKS — transport, TLS, auth, exposure, storage
# ═══════════════════════════════════════════════════════════════


def urls(d: Doc, key: str, default: str = "") -> List[Tuple[str, str, Optional[int], str]]:
    out = []
    for u in addr_list(d.get(key, default)):
        sch, host, port = parse_url(u)
        out.append((sch, host, port, u))
    return out

def _key_or_none(d: Doc, k: str) -> Optional[str]:
    return k if d.has(k) else None

def check_client(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    cl = urls(d, "listen-client-urls", "http://localhost:2379")
    ck = _key_or_none(d, "listen-client-urls")
    plain = [u for s, h, _p, u in cl if s == "http" and is_network(h)]
    tls = [u for s, _h, _p, u in cl if s in ("https", "unixs")]
    wild = [u for _s, h, _p, u in cl if host_scope(h) == "wildcard"]
    if plain:
        out.append(d.f("OEX-001", ck, "listen-client-urls = " + ",".join(plain)))
    if wild:
        out.append(d.f("OEX-002", ck, "listen-client-urls = " + ",".join(wild)))
    adv = [u for s, h, _p, u in urls(d, "advertise-client-urls") if s == "http" and is_network(h)]
    if adv:
        out.append(d.f("OEX-003", "advertise-client-urls", "advertise-client-urls = " + ",".join(adv)))
    cca = tb(d.get("client-cert-auth"))
    if tls and not cca:
        out.append(d.f("OEX-004", _key_or_none(d, "client-cert-auth") or ck,
                       "client-cert-auth = " + ("unset" if cca is None else "false") + " on " + ",".join(tls)))
    elif plain and cca is False:
        out.append(d.f("OEX-004", "client-cert-auth", "client-cert-auth = false (plaintext listener too)"))
    if cca and not d.get("trusted-ca-file"):
        out.append(d.f("OEX-005", "client-cert-auth", "client-cert-auth = true, trusted-ca-file unset"))
    if tb(d.get("auto-tls")):
        out.append(d.f("OEX-006", "auto-tls", "auto-tls = true"))
    if tls and not tb(d.get("auto-tls")) and not (d.get("cert-file") and d.get("key-file")):
        miss = [k for k in ("cert-file", "key-file") if not d.get(k)]
        out.append(d.f("OEX-007", ck, ", ".join(miss) + " missing for " + ",".join(tls)))
    if tls and not plain and cca and d.get("trusted-ca-file"):
        out.append(d.f("OEX-106", ck, "https + client-cert-auth + trusted-ca-file"))
    return out

def check_peer(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    pe = urls(d, "listen-peer-urls", "http://localhost:2380")
    pk = _key_or_none(d, "listen-peer-urls")
    plain = [u for s, h, _p, u in pe if s == "http" and is_network(h)]
    tls = [u for s, _h, _p, u in pe if s == "https"]
    wild = [u for _s, h, _p, u in pe if host_scope(h) == "wildcard"]
    if plain:
        out.append(d.f("OEX-010", pk, "listen-peer-urls = " + ",".join(plain)))
    if wild:
        out.append(d.f("OEX-011", pk, "listen-peer-urls = " + ",".join(wild)))
    adv = [u for s, h, _p, u in urls(d, "initial-advertise-peer-urls") if s == "http" and is_network(h)]
    if adv:
        out.append(d.f("OEX-012", "initial-advertise-peer-urls", "initial-advertise-peer-urls = " + ",".join(adv)))
    ic = str(d.get("initial-cluster") or "")
    bad_ic = [x for x in ic.split(",") if "=http://" in x.replace(" ", "")]
    if bad_ic:
        out.append(d.f("OEX-017", "initial-cluster", "initial-cluster: " + ", ".join(x.strip() for x in bad_ic[:3])))
    pcca = tb(d.get("peer-client-cert-auth"))
    if tls and not pcca:
        out.append(d.f("OEX-013", _key_or_none(d, "peer-client-cert-auth") or pk,
                       "peer-client-cert-auth = " + ("unset" if pcca is None else "false")))
    elif plain and pcca is False:
        out.append(d.f("OEX-013", "peer-client-cert-auth", "peer-client-cert-auth = false (plaintext peers)"))
    if pcca and not d.get("peer-trusted-ca-file"):
        out.append(d.f("OEX-014", "peer-client-cert-auth", "peer-client-cert-auth = true, peer-trusted-ca-file unset"))
    if tb(d.get("peer-auto-tls")):
        out.append(d.f("OEX-015", "peer-auto-tls", "peer-auto-tls = true"))
    if tls and pcca and not (d.get("peer-cert-allowed-cn") or d.get("peer-cert-allowed-hostname")):
        out.append(d.f("OEX-016", "peer-client-cert-auth", "no peer-cert-allowed-cn / peer-cert-allowed-hostname"))
    if tls and not plain and pcca and d.get("peer-trusted-ca-file"):
        out.append(d.f("OEX-107", pk, "https + peer-client-cert-auth + peer-trusted-ca-file"))
    return out

_TLS_FILE_KEYS: List[Tuple[str, str]] = [
    ("cert-file", "cert"), ("key-file", "key"), ("trusted-ca-file", "ca"), ("client-crl-file", "cert"),
    ("client-cert-file", "cert"), ("client-key-file", "key"),
    ("peer-cert-file", "cert"), ("peer-key-file", "key"), ("peer-trusted-ca-file", "ca"),
    ("peer-crl-file", "cert"), ("peer-client-cert-file", "cert"), ("peer-client-key-file", "key"),
]

def check_tls_file_list(d: Doc, refs: List[Tuple[str, Any, str]]) -> List[Dict[str, Any]]:
    """refs: (flag, path value, kind ∈ key/cert/ca)."""
    out: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    base = d.path.parent
    for k, val, kind in refs:
        if not val or not isinstance(val, str) or is_reference(val) or val in seen:
            continue
        seen.add(val)
        rp = d.ctx.real(val, base)
        if not rp.exists():
            out.append(d.f("OEX-025", k, k + " = " + val + " (not found)"))
            continue
        if not CONFIG.get("check_perms", True):
            continue
        if kind == "key":
            if is_world_readable(rp):
                out.append(d.f("OEX-026", k, val + " mode " + mode_str(rp)))
            elif is_group_readable(rp):
                out.append(d.f("OEX-027", k, val + " mode " + mode_str(rp)))
        if is_world_writable(rp) or is_group_writable(rp):
            out.append(d.f("OEX-028", k, val + " mode " + mode_str(rp)))
    return out

def check_tls(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    v = d.get("tls-min-version")
    if v is not None and tls_version_weak(v):
        out.append(d.f("OEX-020", "tls-min-version", "tls-min-version = " + str(v)))
    bad = weak_ciphers(d.get("cipher-suites"))
    if bad:
        out.append(d.f("OEX-021", "cipher-suites", ", ".join(bad[:4]) + (" …" if len(bad) > 4 else "")))
    out.extend(check_tls_file_list(d, [(k, d.get(k), kind) for k, kind in _TLS_FILE_KEYS if d.has(k)]))
    return out

def check_auth_conf(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    at = str(d.get("auth-token") or "").strip()
    if at.lower().startswith("simple"):
        out.append(d.f("OEX-031", "auth-token", "auth-token = simple"))
    elif not at and not d.has("config-file"):
        out.append(d.f("OEX-031", None, "auth-token unset (defaults to simple)", severity="medium"))
    else:
        opts = dict(x.split("=", 1) for x in at.split(",")[1:] if "=" in x)
        sm = opts.get("sign-method", "").upper()
        if at.lower().startswith("jwt") and (sm.startswith("HS") or not (opts.get("priv-key") and opts.get("pub-key"))):
            out.append(d.f("OEX-032", "auth-token", "auth-token jwt sign-method=" + (sm or "unset") +
                           (", no key pair" if not opts.get("priv-key") else "")))
        ttl = duration_seconds(opts.get("ttl"))
        if ttl and ttl > int(CONFIG.get("max_token_ttl_s", 3600)):
            out.append(d.f("OEX-038", "auth-token", "jwt ttl = " + str(opts.get("ttl"))))
        for kname in ("priv-key", "pub-key"):
            if opts.get(kname):
                out.extend(check_tls_file_list(d, [("auth-token", opts[kname],
                                                    "key" if kname == "priv-key" else "cert")]))
    ttl = to_int(d.get("auth-token-ttl"))
    if ttl and ttl > int(CONFIG.get("max_token_ttl_s", 3600)):
        out.append(d.f("OEX-038", "auth-token-ttl", "auth-token-ttl = " + str(ttl) + "s"))
    bc = to_int(d.get("bcrypt-cost"))
    if bc is not None and bc < int(CONFIG.get("min_bcrypt_cost", 10)):
        out.append(d.f("OEX-037", "bcrypt-cost", "bcrypt-cost = " + str(bc)))
    if not d.has("config-file"):
        out.append(d.f("OEX-108", None, "etcdctl auth status / user list / role get guest"))
    return out

def check_exposure(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if tb(d.get("enable-pprof")):
        out.append(d.f("OEX-061", "enable-pprof", "enable-pprof = true"))
    lv = str(d.get("log-level") or "").lower()
    if lv == "debug" or tb(d.get("debug")):
        k = "log-level" if lv == "debug" else "debug"
        out.append(d.f("OEX-062", k, k + " = " + str(d.get(k)).lower()))
    for s, h, _p, u in urls(d, "listen-metrics-urls"):
        if s == "http" and is_network(h):
            out.append(d.f("OEX-063", "listen-metrics-urls", "listen-metrics-urls = " + u))
    if d.get("cors") is not None and "*" in addr_list(d.get("cors")):
        out.append(d.f("OEX-065", "cors", "cors = *"))
    for k in ("enable-v2", "experimental-enable-v2v3"):
        v = d.get(k)
        if v is not None and tb(v) is not False:
            out.append(d.f("OEX-067", k, k + " = " + str(v).lower()))
    return out

def check_storage(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if tb(d.get("unsafe-no-fsync")):
        out.append(d.f("OEX-071", "unsafe-no-fsync", "unsafe-no-fsync = true"))
    if tb(d.get("force-new-cluster")):
        out.append(d.f("OEX-072", "force-new-cluster", "force-new-cluster = true"))
    delegated = d.has("config-file") and not d.has("quota-backend-bytes")
    q = to_int(d.get("quota-backend-bytes"))
    if delegated:
        pass
    elif not q or q <= 0:
        out.append(d.f("OEX-073", _key_or_none(d, "quota-backend-bytes"),
                       "quota-backend-bytes = " + (str(d.get("quota-backend-bytes"))
                                                   if d.has("quota-backend-bytes") else "unset")))
    elif q > int(CONFIG.get("max_quota_gib", 8)) * 1024 ** 3:
        out.append(d.f("OEX-074", "quota-backend-bytes", "quota-backend-bytes = " + str(q) +
                       " (" + str(round(q / 1024 ** 3, 1)) + " GiB)"))
    ret = d.get("auto-compaction-retention")
    is_k8s = d.format == "manifest"
    if (ret is None or str(ret).strip() in ("0", "", "0h", "0s")) and not is_k8s and not d.has("config-file"):
        out.append(d.f("OEX-075", _key_or_none(d, "auto-compaction-retention"),
                       "auto-compaction-retention = " + (str(ret) if ret is not None else "unset")))
    exp = [k for k in d.data if k.startswith("experimental-") and tb(d.get(k)) is not False
           and k not in ("experimental-initial-corrupt-check", "experimental-compact-hash-check-enabled",
                         "experimental-enable-v2v3", "experimental-peer-skip-client-san-verification")]
    if exp:
        out.append(d.f("OEX-076", exp[0], ", ".join(exp[:4])))
    if not (tb(d.get("experimental-initial-corrupt-check")) or tb(d.get("initial-corrupt-check"))) and \
            not d.has("config-file"):
        out.append(d.f("OEX-077", None, "initial corruption check not enabled"))
    if d.has("strict-reconfig-check") and tb(d.get("strict-reconfig-check")) is False:
        out.append(d.f("OEX-078", "strict-reconfig-check", "strict-reconfig-check = false"))
    return out

def check_dir_mode(d: Doc, key: str, value: Any, rid: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not CONFIG.get("check_data_dirs", True) or not CONFIG.get("check_perms", True):
        return out
    if not value or not isinstance(value, str) or is_reference(value):
        return out
    rp = d.ctx.real(value, d.path.parent)
    if not rp.is_dir():
        return out
    m = file_mode(rp)
    if m is not None and m & 0o077:
        out.append(d.f(rid, key if d.has(key) else None, value + " mode " + mode_str(rp) + " (etcd requires 0700)"))
    n = 0
    for dirpath, _dirs, files in os.walk(rp):
        for fn in files:
            n += 1
            if n > 4000:
                return out
            fp = Path(dirpath) / fn
            if _DB_FILE_RE.match(fn) and is_world_readable(fp):
                out.append(d.f("OEX-083", key if d.has(key) else None, d.ctx.display(fp) + " mode " + mode_str(fp)))
    return out

def check_data(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    dd = d.get("data-dir") or (str(d.get("name", "default")) + ".etcd")
    out.extend(check_dir_mode(d, "data-dir", dd, "OEX-082"))
    out.extend(check_dir_mode(d, "wal-dir", d.get("wal-dir"), "OEX-087"))
    return out

def check_secrets(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for k, v in list(d.data.items()) + [("env:" + k, v) for k, v in d.env.items()]:
        name = k[4:] if k.startswith("env:") else k
        if v is None or isinstance(v, bool) or is_reference(v):
            continue
        sv = str(v)
        if _SECRET_FLAG_RE.search(name) and not name.lower().endswith(("-file", "_file", "file")) and sv:
            d.secrets_inline.append(sv)
            out.append(finding("OEX-042", file=d.display, line=d.line(k), evidence=name + "=" + mask_secret(sv)))
        elif name.lower() in ("user", "etcdctl_user", "etcdctl-user") and ":" in sv:
            u, pw = sv.split(":", 1)
            if pw:
                d.secrets_inline.append(pw)
                out.append(finding("OEX-042", file=d.display, line=d.line(k),
                                   evidence=name + "=" + u + ":" + mask_secret(pw)))
    ex = str(d.unit.get("exec", "")) if d.unit else ""
    for m in re.finditer(r"--user[= ]([^\s:]+):(\S+)", ex):
        d.secrets_inline.append(m.group(2))
        out.append(finding("OEX-042", file=d.display, line=d.line("unit:ExecStart"),
                           evidence="--user=" + m.group(1) + ":" + mask_secret(m.group(2))))
    return out

def check_runtime(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if d.format == "unit":
        svc = d.unit.get("service", {})
        user = str(svc.get("User", "")).strip()
        if not user or user in ("root", "0"):
            out.append(finding("OEX-090", file=d.display, line=d.line("unit:User") or d.line("unit:ExecStart"),
                               evidence="User=" + (user or "<unset>")))
        missing = [k for k in ("NoNewPrivileges", "ProtectSystem", "PrivateTmp")
                   if str(svc.get(k, "")).lower() in ("", "no", "false")]
        if missing:
            out.append(finding("OEX-091", file=d.display, line=d.line("unit:ExecStart"),
                               evidence="missing " + ", ".join(missing)))
    if d.format == "manifest" and d.container:
        sc = d.container.get("securityContext") or {}
        if isinstance(sc, dict) and tb(sc.get("privileged")):
            out.append(finding("OEX-092", file=d.display, line=d.line("securityContext"),
                               evidence="securityContext.privileged = true"))
        img = str(d.container.get("image") or "")
        if img and "@sha256:" not in img and (":" not in img.rsplit("/", 1)[-1] or img.endswith(":latest")):
            out.append(finding("OEX-093", file=d.display, line=d.line("image"), evidence="image = " + img))
    return out

def check_hygiene(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for msg, ln in d.errors:
        out.append(finding("OEX-100", file=d.display, line=ln, evidence=msg))
    for key, ln in d.dups:
        out.append(finding("OEX-101", file=d.display, line=ln, evidence=key))
    if d.kind in ("member",):
        for k in d.data:
            if k in ETCD_FLAGS or k.startswith(("experimental", "unsafe")):
                continue
            close = difflib.get_close_matches(k, sorted(_SECURITY_FLAGS), n=1, cutoff=0.8)
            if close and close[0] != k:
                out.append(finding("OEX-102", file=d.display, line=d.line(k),
                                   evidence=k + " → did you mean " + close[0] + "?"))
    return out

def member_summary(d: Doc) -> Dict[str, Any]:
    return {
        "role": "etcd member (" + d.format + ")",
        "name": d.get("name", "default"),
        "client_urls": ",".join(addr_list(d.get("listen-client-urls", "http://localhost:2379")))[:70],
        "peer_urls": ",".join(addr_list(d.get("listen-peer-urls", "http://localhost:2380")))[:70],
        "client_mtls": str(bool(tb(d.get("client-cert-auth")))),
        "peer_mtls": str(bool(tb(d.get("peer-client-cert-auth")))),
        "auth_token": str(d.get("auth-token") or "simple (default)").split(",")[0],
        "data_dir": str(d.get("data-dir") or "-"),
        "metrics": ",".join(addr_list(d.get("listen-metrics-urls"))) or "-",
    }

def audit_member(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for fn in (check_client, check_peer, check_tls, check_auth_conf, check_exposure, check_storage,
               check_data, check_secrets, check_runtime, check_hygiene):
        _safe_run(ff, lambda fn=fn: fn(d), d.display)
    return ff
