from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import base64
import json
import os
import shutil
import tempfile

from .audit_scoring import audit_targets
from .config import CONFIG
from .exports import EXPORTERS
from .hardened_templates import HARDENED_TEMPLATES
from .path_helpers import Ctx
from .rendering import render_result
from .rule_catalogue import RULES
from .ui_primitives import err, info, ok, print_header, section
from .value_helpers import mask_secret

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════


_DEMO_SECRETS: List[str] = ["S3cr3tDemoPassw0rd-unit", "Pl41nT3xtEtcdctlPw-env", "R00tCliPassw0rd-export",
                            "QUJDREVGR0hJSktM"]

_DEMO_ETCD_WEAK = """# OEtcdX demo — deliberately insecure etcd.conf.yml
name: etcd-weak
data-dir: @D@/etcd-data
listen-client-urls: http://0.0.0.0:2379
advertise-client-urls: http://10.0.0.5:2379
listen-peer-urls: http://0.0.0.0:2380
initial-advertise-peer-urls: http://10.0.0.5:2380
initial-cluster: etcd-weak=http://10.0.0.5:2380,etcd-b=http://10.0.0.6:2380
initial-cluster-token: etcd-cluster
listen-metrics-urls: http://0.0.0.0:2381
quota-backend-bytes: 17179869184
auth-token: simple
bcrypt-cost: 4
enable-pprof: true
enable-v2: true
log-level: debug
cors: "*"
unsafe-no-fsync: true
force-new-cluster: true
strict-reconfig-check: false
experimental-enable-distributed-tracing: true
tls-min-version: TLS1.0
cipher-suites: [TLS_RSA_WITH_AES_128_CBC_SHA, TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA]
client-transport-security:
  auto-tls: true
peer-transport-security:
  auto-tls: true
  client-cert-auth: false
"""

_DEMO_ETCD_ENV = """# OEtcdX demo — /etc/default/etcd style environment file
ETCD_NAME="etcd-env"
ETCD_DATA_DIR="/var/lib/etcd"
ETCD_LISTEN_CLIENT_URLS="https://10.0.0.6:2379"
ETCD_CERT_FILE="@D@/tls/missing-server.crt"
ETCD_KEY_FILE="@D@/tls/server-open.key"
ETCD_CLIENT_CERT_AUTH="false"
ETCD_LISTEN_PEER_URLS="https://10.0.0.6:2380"
ETCD_PEER_CLIENT_CERT_AUTH="true"
ETCD_AUTH_TOKEN="jwt,sign-method=HS256,ttl=48h"
ETCD_CLIENT_CERT_AUHT="true"
ETCDCTL_PASSWORD="Pl41nT3xtEtcdctlPw-env"
"""

_DEMO_UNIT = """# OEtcdX demo — etcd.service with flags on ExecStart
[Unit]
Description=etcd key-value store
[Service]
Type=notify
EnvironmentFile=-/etc/default/etcd
Environment="ETCDCTL_USER=root:S3cr3tDemoPassw0rd-unit"
ExecStart=/usr/local/bin/etcd --name etcd-unit \\
  --listen-client-urls=http://0.0.0.0:2379 \\
  --advertise-client-urls=http://192.168.10.5:2379 \\
  --enable-pprof \\
  --unsafe-no-fsync \\
  --quota-backend-bytes=0
Restart=always
[Install]
WantedBy=multi-user.target
"""

_DEMO_POD = """# OEtcdX demo — kubeadm static pod with weakened flags
apiVersion: v1
kind: Pod
metadata:
  name: etcd
spec:
  containers:
  - name: etcd
    image: registry.k8s.io/etcd:latest
    command:
    - etcd
    - --name=cp-1
    - --data-dir=/var/lib/etcd
    - --listen-client-urls=https://0.0.0.0:2379
    - --advertise-client-urls=https://10.0.0.7:2379
    - --cert-file=/etc/kubernetes/pki/etcd/server.crt
    - --key-file=/etc/kubernetes/pki/etcd/server.key
    - --client-cert-auth=false
    - --listen-peer-urls=https://10.0.0.7:2380
    - --peer-client-cert-auth=true
    - --peer-trusted-ca-file=/etc/kubernetes/pki/etcd/ca.crt
    - --listen-metrics-urls=http://0.0.0.0:2381
    securityContext:
      privileged: true
"""

_DEMO_APISERVER = """apiVersion: v1
kind: Pod
metadata:
  name: kube-apiserver
spec:
  containers:
  - name: kube-apiserver
    image: registry.k8s.io/kube-apiserver:v1.31.1
    command:
    - kube-apiserver
    - --etcd-servers=http://10.0.0.7:2379
    - --secure-port=6443
"""

_DEMO_ENC_WEAK = """apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
    providers:
      - identity: {}
      - aescbc:
          keys:
            - name: key1
              secret: QUJDREVGR0hJSktM
"""

_DEMO_AUTH_WEAK = """$ etcdctl --user root:R00tCliPassw0rd-export auth status
Authentication Status: false
AuthRevision: 1
$ etcdctl user list
admin
app
root
test
$ etcdctl user get root
User: root
Roles: root
Password: <none>
$ etcdctl user get admin
User: admin
Roles: root
$ etcdctl user get test
User: test
Roles:
$ etcdctl role get guest
Role guest
KV Read:
	[, <open ended>)
KV Write:
	[, <open ended>)
$ etcdctl role get app
Role app
KV Read:
	(prefix /registry/)
KV Write:
	[/registry/, /registry0) (prefix /registry/)
"""

_DEMO_AUTH_HARD = """$ etcdctl auth status
Authentication Status: true
AuthRevision: 12
$ etcdctl user get root
User: root
Roles: root
$ etcdctl user get apiserver
User: apiserver
Roles: kube
$ etcdctl role get guest
Role guest
KV Read:
KV Write:
$ etcdctl role get kube
Role kube
KV Read:
	(prefix /registry/)
"""

_DEMO_APISERVER_HARD = """apiVersion: v1
kind: Pod
metadata:
  name: kube-apiserver
spec:
  containers:
  - name: kube-apiserver
    image: registry.k8s.io/kube-apiserver:v1.31.1
    command:
    - kube-apiserver
    - --etcd-servers=https://10.0.0.5:2379
    - --etcd-cafile=@D@/tls/ca.crt
    - --etcd-certfile=@D@/tls/apiserver-etcd-client.crt
    - --etcd-keyfile=@D@/tls/apiserver-etcd-client.key
    - --encryption-provider-config=@D@/encryption-config.yaml
"""

_DEMO_EXPECT: Dict[str, List[Tuple[str, str]]] = {
    'etcd.conf.yml': [
        ("OEX-001", "client http on 0.0.0.0"), ("OEX-002", "client wildcard bind"),
        ("OEX-003", "advertised http client URL"), ("OEX-006", "client auto-tls"), ("OEX-010", "peer http"),
        ("OEX-011", "peer wildcard"), ("OEX-012", "advertised http peer"),
        ("OEX-013", "peer client-cert-auth false"), ("OEX-015", "peer auto-tls"),
        ("OEX-017", "initial-cluster http"), ("OEX-020", "TLS1.0"), ("OEX-021", "weak ciphers"),
        ("OEX-031", "simple tokens"), ("OEX-037", "bcrypt-cost 4"), 
        ("OEX-061", "pprof"), ("OEX-062", "debug log"), ("OEX-063", "public metrics"), ("OEX-065", "cors *"),
        ("OEX-067", "v2 API"), ("OEX-071", "unsafe-no-fsync"), ("OEX-072", "force-new-cluster"),
        ("OEX-074", "quota 16 GiB"), ("OEX-075", "no compaction"), ("OEX-076", "experimental flag"),
        ("OEX-078", "strict-reconfig off"), ("OEX-082", "data-dir 0755"),
        ("OEX-083", "db world-readable")],
    'etcd.env': [
        ("OEX-004", "client-cert-auth false on https"), ("OEX-014", "peer CA missing"),
        ("OEX-025", "cert file missing"), ("OEX-026", "key world-readable"), ("OEX-032", "jwt HS256"),
        ("OEX-038", "jwt ttl 48h"), ("OEX-042", "ETCDCTL_PASSWORD inline"), ("OEX-102", "typo client-cert-auht"),
        ("OEX-095", "secret file world-readable")],
    'etcd.service': [
        ("OEX-001", "ExecStart http 0.0.0.0"), ("OEX-061", "--enable-pprof"), ("OEX-071", "--unsafe-no-fsync"),
        ("OEX-073", "quota 0"), ("OEX-042", "ETCDCTL_USER root:pw"), ("OEX-090", "runs as root"),
        ("OEX-091", "no sandboxing"), ("OEX-096", "unit world-writable")],
    'etcd.yaml': [
        ("OEX-002", "static pod wildcard"), ("OEX-004", "--client-cert-auth=false"), ("OEX-016", "no peer CN"),
        ("OEX-063", "metrics 0.0.0.0"), ("OEX-092", "privileged"), ("OEX-093", "image :latest")],
    'kube-apiserver.yaml': [
        ("OEX-052", "no encryption-provider-config"), ("OEX-059", "etcd over http")],
    'encryption-config.yaml': [
        ("OEX-050", "identity first"), ("OEX-053", "aescbc"), ("OEX-054", "12-byte key"),
        ("OEX-055", "config world-readable")],
    'etcdctl-auth.txt': [
        ("OEX-030", "auth disabled"), ("OEX-033", "root without password"), ("OEX-034", "guest RW on /"),
        ("OEX-036", "admin holds root"), ("OEX-039", "app writes /registry"), ("OEX-040", "test user"),
        ("OEX-042", "password on etcdctl command line"), ("OEX-044", "users but auth off"),
        ("OEX-045", "user without role")],
    'etcd-backups': [
        ("OEX-084", "snapshot 0644"), ("OEX-086", "dir 0755"), ("OEX-088", "unencrypted")],
}

_DEMO_EXPECT_PASS: Dict[str, List[str]] = {
    "etcd.conf.yml": ["OEX-106", "OEX-107"], "encryption-config.yaml": ["OEX-057"], "etcdctl-auth.txt": ["OEX-041"],
}

def _demo_hardened(which: str) -> str:
    t = HARDENED_TEMPLATES[which][1]
    for a, b in (("/etc/etcd/pki", "@D@/tls"), ("/var/lib/etcd", "@D@/etcd-data"),
                 ("<unique-per-cluster>", "prod-etcd-7f3a9c41")):
        t = t.replace(a, b)
    return t

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_dir(p: Path, mode: int, files: Dict[str, int]) -> None:
    p.mkdir(parents=True, exist_ok=True)
    for rel, fm in files.items():
        _demo_write(p / rel, "DEMO-DATA\n", fm)
    for dp, _dn, _fn in os.walk(p):
        os.chmod(dp, mode)

def _demo_check(rep: Optional[Dict[str, Any]], expect: List[Tuple[str, str]], missed: List[str]) -> None:
    if rep is None:
        err("report missing"); missed.append("report")
        return
    got = {f["rule"] for f in rep["findings"]}
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)

def _demo_build(tmp: Path) -> Dict[str, List[Tuple[Path, Optional[str]]]]:
    w, h = tmp / "weak", tmp / "hard"
    k1 = base64.b64encode(os.urandom(32)).decode()
    k2 = base64.b64encode(os.urandom(32)).decode()
    _DEMO_SECRETS.extend([k1, k2])
    sub = lambda t, base: t.replace("@D@", str(base)).replace("@KEY1@", k1).replace("@KEY2@", k2)  # noqa: E731
    # weak set
    _demo_dir(w / "etcd-data", 0o755, {"member/snap/db": 0o644, "member/wal/0000-0000.wal": 0o600})
    _demo_write(w / "tls" / "server-open.key", "DEMO PRIVATE KEY PLACEHOLDER\n", 0o644)
    _demo_dir(w / "etcd-backups", 0o755, {"snapshot-20261014.db": 0o644})
    weak = [
        (_demo_write(w / "etcd.conf.yml", sub(_DEMO_ETCD_WEAK, w), 0o644), None),
        (_demo_write(w / "etcd.env", sub(_DEMO_ETCD_ENV, w), 0o644), None),
        (_demo_write(w / "etcd.service", _DEMO_UNIT, 0o644), None),
        (_demo_write(w / "manifests" / "etcd.yaml", _DEMO_POD, 0o600), None),
        (_demo_write(w / "manifests" / "kube-apiserver.yaml", _DEMO_APISERVER, 0o600), None),
        (_demo_write(w / "encryption-config.yaml", _DEMO_ENC_WEAK, 0o644), None),
        (_demo_write(w / "etcdctl-auth.txt", _DEMO_AUTH_WEAK, 0o600), None),
        (w / "etcd-backups", "backup"),
    ]
    os.chmod(w / "etcd.service", 0o666)
    # hardened set
    for fn in ("server.crt", "peer.crt", "ca.crt", "client.crl", "jwt.pub", "apiserver-etcd-client.crt"):
        _demo_write(h / "tls" / fn, "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n", 0o644)
    for fn in ("server.key", "peer.key", "jwt.key", "apiserver-etcd-client.key"):
        _demo_write(h / "tls" / fn, "DEMO PRIVATE KEY PLACEHOLDER\n", 0o600)
    _demo_dir(h / "etcd-data", 0o700, {"member/snap/db": 0o600})
    _demo_dir(h / "etcd-backups", 0o700, {"snapshot-20261014.db.gpg": 0o600})
    enc = HARDENED_TEMPLATES["encryption"][1].replace("<base64 32-byte key, current>", "@KEY1@").replace(
        "<base64 32-byte key, previous>", "@KEY2@")
    hard = [
        (_demo_write(h / "etcd.conf.yml", sub(_demo_hardened("etcd"), h), 0o640), None),
        (_demo_write(h / "etcd.service", _demo_hardened("systemd"), 0o644), None),
        (_demo_write(h / "encryption-config.yaml", sub(enc, h), 0o600), None),
        (_demo_write(h / "manifests" / "kube-apiserver.yaml", sub(_DEMO_APISERVER_HARD, h), 0o600), None),
        (_demo_write(h / "etcdctl-auth.txt", _DEMO_AUTH_HARD, 0o600), None),
        (h / "etcd-backups", "backup"),
    ]
    return {"weak": weak, "hard": hard}

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="oetcdx-demo-"))
    rc = 0
    n_secrets = len(_DEMO_SECRETS)
    try:
        os.chmod(tmp, 0o700)
        built = _demo_build(tmp)
        ctx = Ctx(None)
        res_w = audit_targets(built["weak"], ctx)
        res_h = audit_targets(built["hard"], ctx)
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        by_w = {Path(r["path"]).name: r for r in res_w["reports"]}
        for key, exp in _DEMO_EXPECT.items():
            section("weak " + key)
            _demo_check(by_w.get(key), exp, missed)
            r = by_w.get(key)
            if r and key in ("etcd.conf.yml", "etcdctl-auth.txt", "encryption-config.yaml") and \
                    r["score"]["grade"] not in ("E", "F"):
                err(key + " graded " + r["score"]["grade"] + " (expected E/F)")
                missed.append("grade-" + key)
        section("hardened set (member, unit, encryption, apiserver, RBAC, backups)")
        for r in res_h["reports"]:
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            name = Path(r["path"]).name
            if bad:
                for f in bad:
                    err("hardened false positive: " + name + " " + f["rule"] + " " + f["title"] +
                        " [" + f["evidence"] + "]")
                missed.append("hardened-fp-" + name)
            else:
                ok("hardened " + name.ljust(24) + " no medium/high/critical findings (grade " +
                   r["score"]["grade"] + ")")
            got = {f["rule"] for f in r["findings"]}
            for rid in _DEMO_EXPECT_PASS.get(name, []):
                if rid in got:
                    ok(rid + "  recognised — " + RULES[rid]["title"])
                else:
                    err(rid + "  not recognised — " + RULES[rid]["title"]); missed.append(rid + "-pass")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no secret leakage")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            total = sum(len(v) for v in _DEMO_EXPECT.values())
            ok("Self-test passed — " + str(total) + " expected detections present, hardened set clean.")
    finally:
        del _DEMO_SECRETS[n_secrets:]
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
