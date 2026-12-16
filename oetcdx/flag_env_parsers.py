from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import re
import shlex

from .yaml_parser import yaml_scalar

# ═══════════════════════════════════════════════════════════════
# FLAG / ENV / UNIT PARSERS
# ═══════════════════════════════════════════════════════════════


_ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*(.*?)\s*$")

def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        return v[1:-1]
    return v

def _flag_val(v: Optional[str]) -> Any:
    if v is None:
        return True
    return yaml_scalar(_unquote(v))

def env_to_flag(name: str) -> Optional[str]:
    if name.startswith("ETCD_") and not name.startswith("ETCDCTL_"):
        return name[5:].lower().replace("_", "-")
    return None

def parse_flag_tokens(tokens: List[str], ln_of: Optional[List[int]] = None
                      ) -> Tuple[Dict[str, Any], Dict[str, int], List[Tuple[str, int]]]:
    """Parse ['--a=b', '--c', 'd', '--e'] style argument vectors."""
    data: Dict[str, Any] = {}
    lines: Dict[str, int] = {}
    dups: List[Tuple[str, int]] = []
    i = 0
    while i < len(tokens):
        t = tokens[i]
        ln = ln_of[i] if ln_of and i < len(ln_of) else 0
        if t.startswith("-") and len(t) > 1 and not re.match(r"^-\d", t):
            name = t.lstrip("-")
            val: Optional[str] = None
            if "=" in name:
                name, val = name.split("=", 1)
            elif i + 1 < len(tokens) and not tokens[i + 1].startswith("-"):
                nxt = tokens[i + 1]
                # boolean flags take no separate value unless it is literally true/false
                if name in _BOOL_FLAGS and nxt.lower() not in ("true", "false"):
                    val = None
                else:
                    val = nxt
                    i += 1
            name = name.lower()
            if name in data:
                dups.append((name, ln))
            data[name] = _flag_val(val)
            lines[name] = ln
        i += 1
    return data, lines, dups

_BOOL_FLAGS: Set[str] = {
    "client-cert-auth", "peer-client-cert-auth", "auto-tls", "peer-auto-tls", "enable-pprof", "enable-v2",
    "debug", "force-new-cluster", "strict-reconfig-check", "unsafe-no-fsync", "enable-grpc-gateway",
    "experimental-initial-corrupt-check", "experimental-enable-v2v3", "socket-reuse-port", "socket-reuse-address",
    "initial-corrupt-check", "experimental-peer-skip-client-san-verification", "pre-vote",
    "experimental-compact-hash-check-enabled", "allow-privileged", "insecure-skip-tls-verify",
}

def _logical_lines(text: str) -> List[Tuple[str, int]]:
    """Join backslash-continued lines; keep the starting line number."""
    out: List[Tuple[str, int]] = []
    buf = ""
    start = 0
    for ln, raw in enumerate(text.splitlines(), 1):
        s = raw.rstrip()
        if not buf:
            start = ln
        if s.endswith("\\"):
            buf += s[:-1] + " "
            continue
        buf += s
        out.append((buf, start))
        buf = ""
    if buf:
        out.append((buf, start))
    return out

def _split_cmd(s: str) -> List[str]:
    try:
        return shlex.split(s, comments=False)
    except ValueError:
        return s.split()

def parse_envfile(text: str) -> Tuple[Dict[str, Any], Dict[str, int], Dict[str, Any], List[Tuple[str, int]]]:
    """ETCD_FOO=bar files. Returns (flags, lines, other_env, dups)."""
    data: Dict[str, Any] = {}
    lines: Dict[str, int] = {}
    other: Dict[str, Any] = {}
    dups: List[Tuple[str, int]] = []
    for s, ln in _logical_lines(text):
        s = s.strip()
        if not s or s.startswith("#"):
            continue
        m = _ENV_LINE_RE.match(s)
        if not m:
            continue
        val = _unquote(m.group(2))
        fk = env_to_flag(m.group(1))
        if fk:
            if fk in data:
                dups.append((fk, ln))
            data[fk] = _flag_val(val)
            lines[fk] = ln
        else:
            other[m.group(1)] = val
            lines["env:" + m.group(1)] = ln
    return data, lines, other, dups

def parse_unit(text: str) -> Dict[str, Any]:
    """systemd unit: [Service] keys, Environment=, EnvironmentFile=, ExecStart flags."""
    res: Dict[str, Any] = {"flags": {}, "lines": {}, "env": {}, "service": {}, "envfiles": [], "dups": [],
                           "exec": ""}
    section_name = ""
    for s, ln in _logical_lines(text):
        st = s.strip()
        if not st or st.startswith(("#", ";")):
            continue
        if st.startswith("[") and st.endswith("]"):
            section_name = st[1:-1].strip().lower()
            continue
        if "=" not in st:
            continue
        k, v = st.split("=", 1)
        k = k.strip()
        v = v.strip()
        if section_name != "service":
            continue
        res["service"][k] = v
        res["lines"]["unit:" + k] = ln
        if k == "Environment":
            for tok in _split_cmd(v):
                if "=" in tok:
                    ek, ev = tok.split("=", 1)
                    fk = env_to_flag(ek)
                    if fk:
                        res["flags"][fk] = _flag_val(ev)
                        res["lines"][fk] = ln
                    else:
                        res["env"][ek] = ev
                        res["lines"]["env:" + ek] = ln
        elif k == "EnvironmentFile":
            res["envfiles"].append((v.lstrip("-"), ln))
        elif k == "ExecStart" and v:
            res["exec"] = v
            toks = _split_cmd(v.lstrip("-@+!:"))
            if toks and "etcd" in Path(toks[0]).name:
                toks = toks[1:]
            data, lines, dups = parse_flag_tokens(toks, [ln] * len(toks))
            for fk, fv in data.items():
                if fk in res["flags"]:
                    res["dups"].append((fk, ln))
                res["flags"][fk] = fv
                res["lines"][fk] = ln
    return res
