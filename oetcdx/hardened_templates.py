from __future__ import annotations

from typing import Dict, Optional, Tuple
import re
import textwrap

from .finding_model import CATEGORIES, KINDS, RULE_PREFIX
from .rule_catalogue import RULES

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════


HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "etcd": ("etcd-hardened.conf.yml", """# ── OEtcdX hardened baseline — etcd 3.5+ member ──
name: etcd-1
data-dir: /var/lib/etcd                    # chown etcd:etcd, chmod 0700
listen-client-urls: https://10.0.0.5:2379,https://127.0.0.1:2379
advertise-client-urls: https://10.0.0.5:2379
listen-peer-urls: https://10.0.0.5:2380
initial-advertise-peer-urls: https://10.0.0.5:2380
initial-cluster: etcd-1=https://10.0.0.5:2380,etcd-2=https://10.0.0.6:2380,etcd-3=https://10.0.0.7:2380
initial-cluster-token: <unique-per-cluster>
initial-cluster-state: new
listen-metrics-urls: http://127.0.0.1:2381
metrics: basic
quota-backend-bytes: 8589934592
auto-compaction-mode: periodic
auto-compaction-retention: "1h"
auth-token: jwt,pub-key=/etc/etcd/pki/jwt.pub,priv-key=/etc/etcd/pki/jwt.key,sign-method=RS256,ttl=10m
log-level: info
enable-pprof: false
enable-v2: false
strict-reconfig-check: true
experimental-initial-corrupt-check: true
experimental-compact-hash-check-enabled: true
tls-min-version: TLS1.2
cipher-suites: [TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384]
client-transport-security:
  cert-file: /etc/etcd/pki/server.crt
  key-file: /etc/etcd/pki/server.key       # 0600
  client-cert-auth: true
  trusted-ca-file: /etc/etcd/pki/ca.crt
  crl-file: /etc/etcd/pki/client.crl
  auto-tls: false
peer-transport-security:
  cert-file: /etc/etcd/pki/peer.crt
  key-file: /etc/etcd/pki/peer.key         # 0600
  client-cert-auth: true
  trusted-ca-file: /etc/etcd/pki/ca.crt
  allowed-cn: etcd-peer
  auto-tls: false
# after start: etcdctl user add root && etcdctl user grant-role root root && etcdctl auth enable
"""),
    "systemd": ("etcd.service", """# ── OEtcdX hardened baseline — /etc/systemd/system/etcd.service ──
[Unit]
Description=etcd key-value store

[Service]
Type=notify
User=etcd
Group=etcd
ExecStart=/usr/local/bin/etcd --config-file=/etc/etcd/etcd.conf.yml
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/etcd
CapabilityBoundingSet=
UMask=0077

[Install]
WantedBy=multi-user.target
"""),
    "encryption": ("encryption-config.yaml", """# ── OEtcdX hardened baseline — kube-apiserver EncryptionConfiguration ──
# chmod 0600, pass with --encryption-provider-config; prefer kms v2 when a KMS is available
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
      - configmaps
    providers:
      - aesgcm:
          keys:
            - name: key-2026-10
              secret: <base64 32-byte key, current>
            - name: key-2026-04
              secret: <base64 32-byte key, previous>
      - identity: {}                       # read fallback only, never first
"""),
}

def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(HARDENED_TEMPLATES[k][1] for k in HARDENED_TEMPLATES)

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = RULE_PREFIX + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  applies to  : " + KINDS.get(r["scope"], r["scope"]),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
