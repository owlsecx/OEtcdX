from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import re

from .etcdctl_parser import parse_etcdctl
from .flag_env_parsers import _flag_val, _logical_lines, _split_cmd, env_to_flag, parse_envfile, parse_flag_tokens, parse_unit
from .knowledge_base import _TS_CLIENT_MAP, _TS_PEER_MAP
from .path_helpers import Ctx
from .rule_catalogue import finding
from .yaml_parser import ParseError, parse_yaml

# ═══════════════════════════════════════════════════════════════
# DOCUMENT MODEL
# ═══════════════════════════════════════════════════════════════


def detect_kind(text: str, name: str = "") -> Tuple[str, str]:
    """Return (kind, format). kind ∈ KINDS; format describes the syntax."""
    t = text
    if re.search(r"^\s*kind\s*:\s*[\"']?EncryptionConfig(uration)?\b", t, re.M):
        return "encryption", "yaml"
    if re.search(r"^\s*kind\s*:\s*[\"']?Pod\b", t, re.M) or re.search(r"^\s*containers\s*:", t, re.M):
        if re.search(r"kube-apiserver", t):
            return "apiserver", "manifest"
        return "member", "manifest"
    if re.search(r"^\s*\[Service\]", t, re.M) or re.search(r"^\s*ExecStart\s*=", t, re.M):
        return "member", "unit"
    if re.search(r"^\s*Authentication\s+(Status|Enabled)\s*:", t, re.M | re.I) or \
            re.search(r"^\s*(Role\s+\S+|User\s*:\s*\S+|KV\s+(Read|Write)\s*:)", t, re.M) or \
            re.search(r"^\s*(\$\s*)?(\S*/)?etcdctl\s+(auth|user|role)\b", t, re.M):
        return "auth", "etcdctl"
    if re.search(r"^\s*(export\s+)?ETCD_[A-Z0-9_]+\s*=", t, re.M):
        return "member", "env"
    if re.search(r"(^|\s)--(listen-client-urls|data-dir|name|advertise-client-urls|client-cert-auth)\b", t):
        return "member", "flags"
    return "member", "yaml"

class Doc:
    """One audited artefact (member config, etcdctl export, encryption config, apiserver, backup dir)."""

    def __init__(self, path: Path, ctx: Ctx, kind: Optional[str] = None) -> None:
        self.path = path
        self.ctx = ctx
        self.display = ctx.display(path)
        self.kind = kind or ""
        self.format = ""
        self.text = ""
        self.data: Dict[str, Any] = {}          # member/apiserver: flag → value
        self.origin: Dict[str, int] = {}
        self.errors: List[Tuple[str, int]] = []
        self.dups: List[Tuple[str, int]] = []
        self.read_error = ""
        self.env: Dict[str, Any] = {}           # non-ETCD_ environment variables
        self.unit: Dict[str, Any] = {}
        self.pod: Dict[str, Any] = {}
        self.container: Dict[str, Any] = {}
        self.auth: Dict[str, Any] = {}
        self.yaml_docs: List[Any] = []
        self.secrets_inline: List[str] = []

    # ── loading ─────────────────────────────────────────────
    def load(self) -> "Doc":
        if self.kind == "backup" or self.path.is_dir():
            self.kind = "backup"
            self.format = "directory"
            return self
        try:
            self.text = self.path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.read_error = str(e)
            return self
        return self.parse_text(self.text)

    def parse_text(self, text: str) -> "Doc":
        self.text = text
        kind, fmt = detect_kind(text, self.path.name)
        if not self.kind:
            self.kind = kind
        self.format = fmt
        try:
            if self.kind == "auth":
                self.auth = parse_etcdctl(text)
                self.origin = dict(self.auth.get("lines", {}))
            elif self.kind == "encryption":
                docs, lines, dups = parse_yaml(text)
                self.yaml_docs = docs
                self.origin = lines
                self.dups = dups
            elif fmt == "manifest":
                self._load_manifest(text)
            elif fmt == "unit":
                u = parse_unit(text)
                self.unit = u
                self.data = u["flags"]
                self.origin = u["lines"]
                self.env = u["env"]
                self.dups = u["dups"]
            elif fmt == "env":
                self.data, self.origin, self.env, self.dups = parse_envfile(text)
            elif fmt == "flags":
                toks: List[str] = []
                lns: List[int] = []
                for s, ln in _logical_lines(text):
                    if s.strip().startswith("#"):
                        continue
                    for tk in _split_cmd(s):
                        toks.append(tk)
                        lns.append(ln)
                if toks and "etcd" in Path(toks[0]).name and not toks[0].startswith("-"):
                    toks, lns = toks[1:], lns[1:]
                self.data, self.origin, self.dups = parse_flag_tokens(toks, lns)
            else:
                docs, lines, dups = parse_yaml(text)
                self.dups = dups
                d0 = docs[0] if docs and isinstance(docs[0], dict) else {}
                self._load_conf(d0, lines)
        except ParseError as e:
            self.errors.append((e.msg, e.line))
        return self

    def _load_conf(self, conf: Dict[str, Any], lines: Dict[str, int]) -> None:
        """etcd.conf.yml: flatten client-/peer-transport-security onto flag names."""
        for k, v in conf.items():
            k = str(k)
            if k in ("client-transport-security", "peer-transport-security") and isinstance(v, dict):
                mp = _TS_PEER_MAP if k.startswith("peer") else _TS_CLIENT_MAP
                for sk, sv in v.items():
                    nk = mp.get(str(sk), ("peer-" if k.startswith("peer") else "") + str(sk))
                    self.data[nk] = sv
                    self.origin[nk] = lines.get(k + "." + str(sk), lines.get(k, 0))
            else:
                self.data[k] = v
                self.origin[k] = lines.get(k, 0)

    def _load_manifest(self, text: str) -> None:
        docs, lines, dups = parse_yaml(text)
        self.dups = dups
        self.yaml_docs = docs
        want = "kube-apiserver" if self.kind == "apiserver" else "etcd"
        for di, pod in enumerate(docs):
            if not isinstance(pod, dict):
                continue
            spec = pod.get("spec") or {}
            conts = spec.get("containers") or [] if isinstance(spec, dict) else []
            for ci, c in enumerate(conts if isinstance(conts, list) else []):
                if not isinstance(c, dict):
                    continue
                cmd = list(c.get("command") or []) if isinstance(c.get("command"), list) else []
                args = list(c.get("args") or []) if isinstance(c.get("args"), list) else []
                head = " ".join(str(x) for x in cmd[:1]) + " " + str(c.get("name", ""))
                if want not in head and not (want == "etcd" and "etcd" in str(c.get("image", ""))):
                    continue
                pref = ("" if di == 0 else "#" + str(di) + ".") + "spec.containers[" + str(ci) + "]"
                toks: List[str] = []
                lns: List[int] = []
                for key, seq in (("command", cmd), ("args", args)):
                    for ii, tk in enumerate(seq):
                        if key == "command" and ii == 0:
                            continue
                        toks.append(str(tk))
                        lns.append(lines.get(pref + "." + key + "[" + str(ii) + "]", 0))
                self.data, self.origin, fd = parse_flag_tokens(toks, lns)
                self.dups.extend(fd)
                self.pod = pod
                self.container = c
                self.origin["image"] = lines.get(pref + ".image", 0)
                self.origin["securityContext"] = lines.get(pref + ".securityContext", 0)
                for e in c.get("env") or [] if isinstance(c.get("env"), list) else []:
                    if isinstance(e, dict) and e.get("name"):
                        fk = env_to_flag(str(e["name"]))
                        if fk and "value" in e:
                            self.data[fk] = _flag_val(str(e.get("value")))
                        elif "value" in e:
                            self.env[str(e["name"])] = e.get("value")
                return
        if not self.data:
            self.errors.append(("no " + want + " container found in manifest", 0))

    # ── access ──────────────────────────────────────────────
    def get(self, key: str, default: Any = None) -> Any:
        return self.data.get(key, default)

    def has(self, key: str) -> bool:
        return key in self.data

    def line(self, key: Optional[str]) -> int:
        return self.origin.get(key or "", 0)

    def f(self, rid: str, key: Optional[str], evidence: str = "", **kw: Any) -> Dict[str, Any]:
        return finding(rid, evidence=evidence, file=self.display, line=self.line(key), **kw)
