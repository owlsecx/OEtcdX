from __future__ import annotations

from typing import Dict, Set
import re

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════


ETCD_FLAGS: Set[str] = set("""
name data-dir wal-dir snapshot-count heartbeat-interval election-timeout quota-backend-bytes listen-peer-urls
listen-client-urls listen-client-http-urls max-snapshots max-wals cors initial-advertise-peer-urls
initial-cluster initial-cluster-token initial-cluster-state strict-reconfig-check enable-v2 enable-pprof
proxy proxy-failure-wait proxy-refresh-interval proxy-dial-timeout proxy-write-timeout proxy-read-timeout
debug log-level logger log-outputs log-format log-rotation-config-json enable-log-rotation force-new-cluster
auto-compaction-mode auto-compaction-retention discovery discovery-fallback discovery-proxy discovery-srv
discovery-srv-name discovery-token discovery-endpoints advertise-client-urls listen-metrics-urls metrics
auth-token auth-token-ttl bcrypt-cost host-whitelist cipher-suites tls-min-version tls-max-version
max-request-bytes max-txn-ops max-concurrent-streams grpc-keepalive-min-time grpc-keepalive-interval
grpc-keepalive-timeout cert-file key-file client-cert-auth trusted-ca-file auto-tls client-crl-file
client-cert-file client-key-file client-cert-allowed-hostname peer-cert-file peer-key-file
peer-client-cert-auth peer-trusted-ca-file peer-auto-tls peer-crl-file peer-cert-allowed-cn
peer-cert-allowed-hostname peer-client-cert-file peer-client-key-file self-signed-cert-validity
experimental-enable-v2v3 experimental-initial-corrupt-check experimental-compact-hash-check-enabled
experimental-corrupt-check-time experimental-enable-distributed-tracing experimental-peer-skip-client-san-verification
experimental-enable-lease-checkpoint experimental-watch-progress-notify-interval experimental-backend-bbolt-freelist-type
experimental-txn-mode-write-with-shared-buffer experimental-warning-apply-duration experimental-memory-mlock
initial-corrupt-check compact-hash-check-enabled unsafe-no-fsync enable-grpc-gateway socket-reuse-port
socket-reuse-address backend-batch-limit backend-batch-interval quota-backend-bytes v2-deprecation
snapshot-catchup-entries pre-vote downgrade-check-time logger zap-log-level config-file
""".split())

_SECURITY_FLAGS: Set[str] = {
    "client-cert-auth", "peer-client-cert-auth", "auto-tls", "peer-auto-tls", "listen-client-urls",
    "listen-peer-urls", "trusted-ca-file", "peer-trusted-ca-file", "enable-pprof", "enable-v2",
    "quota-backend-bytes", "auth-token", "listen-metrics-urls", "tls-min-version", "cipher-suites",
    "cert-file", "key-file", "peer-cert-file", "peer-key-file", "advertise-client-urls", "unsafe-no-fsync",
    "initial-advertise-peer-urls", "peer-cert-allowed-cn", "client-crl-file", "host-whitelist", "bcrypt-cost",
}

# client-transport-security / peer-transport-security sub-keys → flag names
_TS_CLIENT_MAP: Dict[str, str] = {
    "cert-file": "cert-file", "key-file": "key-file", "client-cert-auth": "client-cert-auth",
    "trusted-ca-file": "trusted-ca-file", "auto-tls": "auto-tls", "crl-file": "client-crl-file",
    "client-cert-file": "client-cert-file", "client-key-file": "client-key-file",
    "allowed-hostname": "client-cert-allowed-hostname", "skip-client-san-verification": "client-skip-san",
}
_TS_PEER_MAP: Dict[str, str] = {
    "cert-file": "peer-cert-file", "key-file": "peer-key-file", "client-cert-auth": "peer-client-cert-auth",
    "trusted-ca-file": "peer-trusted-ca-file", "auto-tls": "peer-auto-tls", "crl-file": "peer-crl-file",
    "allowed-cn": "peer-cert-allowed-cn", "allowed-hostname": "peer-cert-allowed-hostname",
    "client-cert-file": "peer-client-cert-file", "client-key-file": "peer-client-key-file",
    "skip-client-san-verification": "experimental-peer-skip-client-san-verification",
}

_SECRET_FLAG_RE = re.compile(r"(password|passwd|secret|token-secret|priv-key-pass|api-key|credential)", re.I)

_WEAK_CIPHER_RE = re.compile(
    r"(NULL|EXPORT|_anon_|ANON|RC4|_DES_|DES40|3DES|DES_EDE|_MD5|IDEA|SEED|"
    r"^TLS_RSA_WITH_|^SSL_RSA_|_CBC_SHA$|_CBC_SHA256$|PSK)", re.I)

_LEGACY_TLS_RE = re.compile(r"^(tls_?v?1(_|\.)?[01]?|tlsv?1(\.[01])?|tls10|tls11|ssl.*|1\.[01]|vers?tls1[01])$", re.I)

_DEFAULT_USER_NAMES: Set[str] = {"test", "admin", "demo", "guest", "user", "etcd", "default", "temp", "tmp"}

_SNAPSHOT_RE = re.compile(r"(^snapshot.*\.db$|.*etcd.*\.db$|.*\.snapshot$|^backup.*\.db$|.*-snapshot-.*)", re.I)
_DB_FILE_RE = re.compile(r"^(db|.*\.wal|.*\.snap|.*\.snap\.db)$")
