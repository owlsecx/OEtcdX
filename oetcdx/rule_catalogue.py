from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .finding_model import _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE  (id → metadata; CWE + MITRE ATT&CK mapping)
# ═══════════════════════════════════════════════════════════════


def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str, scope: str = "member") -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix,
                 "scope": scope}

RULES: Dict[str, Dict[str, str]] = dict([
    # ── client transport ─────────────────────────────────────
    _rule('OEX-001', 'client', 'critical', 'Client URL served over plaintext http on a network interface', 'CWE-319', 'T1040',
          'listen-client-urls contains an http:// URL bound to a non-loopback address. Every key, value, lease and auth '
          'token (including Kubernetes Secrets stored under /registry/secrets) crosses the network in clear text and any '
          'host that can reach port 2379 can talk to the v3 gRPC API.', 'Serve clients only over https:// (cert-file, '
          'key-file, trusted-ca-file) and keep http:// strictly on 127.0.0.1 if a local plaintext listener is unavoidable.'),
    _rule('OEX-002', 'client', 'high', 'Client listener bound to all interfaces (0.0.0.0 / [::])', 'CWE-1327', 'T1046',
          'The client API listens on the wildcard address, so it is reachable from every network the host is attached to, '
          'including management, pod and public networks.', 'Bind listen-client-urls to the specific private IP used by the '
          'control plane plus 127.0.0.1, and restrict 2379/tcp with a host firewall to API servers and backup hosts.'),
    _rule('OEX-003', 'client', 'high', 'Advertised client URL uses plaintext http', 'CWE-319', 'T1557',
          'advertise-client-urls publishes an http:// endpoint. Clients and the cluster member list will direct traffic to '
          'the plaintext endpoint even if an https listener also exists.', 'Advertise only https:// client URLs that match '
          'the server certificate SANs.'),
    _rule('OEX-004', 'client', 'high', 'Client certificate authentication disabled (client-cert-auth false)',
          'CWE-306', 'T1078', 'TLS is served to clients but client-cert-auth is false or unset, so any network peer can '
          'open a TLS session and issue requests. With RBAC disabled this means full anonymous read/write of the keyspace.',
          'Set client-cert-auth: true and trusted-ca-file to the CA that signs API-server / etcdctl client certs.'),
    _rule('OEX-005', 'client', 'high', 'client-cert-auth enabled without trusted-ca-file', 'CWE-295', 'T1557',
          'client-cert-auth is true but no trusted-ca-file is configured, so client certificates are verified against the '
          'system trust store — any certificate from a public CA would be accepted.', 'Point trusted-ca-file at a dedicated '
          'etcd client CA (never the OS bundle).'),
    _rule('OEX-006', 'client', 'medium', 'Client auto-tls enabled (self-signed, unverifiable certificates)',
          'CWE-295', 'T1557', 'auto-tls generates a throw-away self-signed certificate. Clients cannot pin or verify it, '
          'which invites --insecure-skip-tls-verify and makes man-in-the-middle trivial.', 'Set auto-tls: false and issue '
          'certificates from a managed etcd CA (cfssl, kubeadm, cert-manager, Vault PKI).'),
    _rule('OEX-007', 'client', 'high', 'https client URL without cert-file / key-file', 'CWE-319', 'T1040',
          'An https:// client listener is configured but cert-file or key-file is missing and auto-tls is not set: etcd '
          'will refuse to start or an operator will "fix" it by switching to http.', 'Configure cert-file and key-file for '
          'the client listener.'),
    # ── peer transport ───────────────────────────────────────
    _rule('OEX-010', 'peer', 'critical', 'Peer URL served over plaintext http on a network interface', 'CWE-319', 'T1557',
          'listen-peer-urls contains a non-loopback http:// URL. Raft messages, snapshots (the whole database) and '
          'membership changes are replicated in clear text and an attacker can join or impersonate a member.',
          'Use https:// peer URLs with peer-cert-file, peer-key-file, peer-trusted-ca-file and peer-client-cert-auth: true.'),
    _rule('OEX-011', 'peer', 'high', 'Peer listener bound to all interfaces', 'CWE-1327', 'T1046',
          'The Raft peer port 2380 listens on 0.0.0.0 / [::] and is reachable from every attached network.',
          'Bind listen-peer-urls to the dedicated cluster interface and firewall 2380/tcp to member IPs only.'),
    _rule('OEX-012', 'peer', 'high', 'Advertised peer URL uses plaintext http', 'CWE-319', 'T1557',
          'initial-advertise-peer-urls publishes an http:// address; other members replicate to it in clear text.',
          'Advertise https:// peer URLs only.'),
    _rule('OEX-013', 'peer', 'high', 'Peer certificate authentication disabled (peer-client-cert-auth false)',
          'CWE-306', 'T1078', 'Peers are not required to present a certificate signed by the peer CA. Anyone who can reach '
          '2380 can pose as a member, receive snapshots or disrupt Raft.', 'Set peer-transport-security.client-cert-auth: '
          'true (flag --peer-client-cert-auth).'),
    _rule('OEX-014', 'peer', 'high', 'Peer client-cert-auth enabled without peer-trusted-ca-file', 'CWE-295', 'T1557',
          'Peer certificates are verified against the system trust store instead of the cluster peer CA.',
          'Set peer-trusted-ca-file to the dedicated etcd peer CA.'),
    _rule('OEX-015', 'peer', 'medium', 'Peer auto-tls enabled (self-signed peer certificates)', 'CWE-295', 'T1557',
          'peer-auto-tls makes every member generate a self-signed certificate; peers cannot authenticate each other, so '
          'encryption without identity is all that remains.', 'Disable peer-auto-tls and issue peer certificates from a '
          'cluster CA.'),
    _rule('OEX-016', 'peer', 'medium', 'No peer identity allow-list (peer-cert-allowed-cn / -hostname)', 'CWE-284', 'T1078',
          'Any certificate issued by the peer CA is accepted as a member. If that CA also signs client or node '
          'certificates, a client certificate can be used to join Raft.', 'Set peer-cert-allowed-cn (or '
          'peer-cert-allowed-hostname) to the identity carried by member certificates, or use a CA that signs nothing but '
          'peer certificates.'),
    _rule('OEX-017', 'peer', 'high', 'initial-cluster lists plaintext http peers', 'CWE-319', 'T1557',
          'The bootstrap member list contains http:// peer URLs, so cluster formation happens without TLS.',
          'Rewrite initial-cluster with https:// peer URLs.'),
    # ── TLS parameters & key material ────────────────────────
    _rule('OEX-020', 'tls', 'high', 'Legacy TLS version permitted (tls-min-version < TLS1.2)', 'CWE-327', 'T1557',
          'tls-min-version allows TLS 1.0/1.1, which lack modern AEAD suites and are deprecated by RFC 8996.',
          'Set tls-min-version: TLS1.2 (or TLS1.3 when every client supports it).'),
    _rule('OEX-021', 'tls', 'high', 'Weak cipher suites configured', 'CWE-327', 'T1557', 'cipher-suites contains CBC, RSA '
          'key-exchange, 3DES, RC4 or NULL suites without forward secrecy.', 'Restrict cipher-suites to ECDHE + AES-GCM / '
          'CHACHA20-POLY1305 suites.'),
    _rule('OEX-025', 'tls', 'low', 'Referenced certificate / key file not found', 'CWE-1188', '',
          'A TLS file path points to a file that does not exist; etcd will fail to start or fall back to an unexpected '
          'configuration.', 'Fix the path or provision the file before starting etcd.'),
    _rule('OEX-026', 'tls', 'critical', 'Private key world-readable', 'CWE-732', 'T1552.004', 'An etcd server, peer or '
          'client private key is readable by every local user, who can impersonate the member or the API server and read '
          'the whole keyspace.', 'chown etcd:etcd <key> && chmod 0600 <key>.'),
    _rule('OEX-027', 'tls', 'medium', 'Private key group-readable', 'CWE-732', 'T1552.004', 'An etcd private key is '
          'readable by its owning group.', 'chmod 0600 <key>.'),
    _rule('OEX-028', 'tls', 'high', 'Certificate or CA file writable by other users', 'CWE-732', 'T1553.004',
          'A certificate or trusted CA file is group/world-writable; a local user can swap the CA and have their own client '
          'certificates trusted.', 'chmod 0644 (certificates) / 0644 (CA) owned by root or etcd; never '
          'group/world-writable.'),
    # ── auth & RBAC ──────────────────────────────────────────
    _rule('OEX-030', 'auth', 'critical', 'etcd authentication (RBAC) disabled', 'CWE-306', 'T1078',
          'etcdctl auth status reports authentication disabled: every client that reaches the API — or that holds any '
          'certificate from the client CA — has full read/write on every key.', 'Create root (etcdctl user add root), grant '
          'it the root role, then etcdctl auth enable. Use per-client users / CN-mapped users with least-privilege roles.', 'auth'),
    _rule('OEX-031', 'auth', 'high', 'Simple (non-expiring, unsigned) auth tokens', 'CWE-613', 'T1550.001',
          'auth-token is simple (the default). Simple tokens are random strings held in member memory, cannot be verified '
          'across members and are vulnerable to token reuse; etcd upstream recommends jwt in production.',
          'auth-token: jwt,pub-key=…,priv-key=…,sign-method=RS256 (or ES256), ttl=10m.'),
    _rule('OEX-032', 'auth', 'medium', 'JWT auth tokens use a symmetric or weak signing method', 'CWE-327', 'T1606',
          'auth-token jwt uses an HS* (shared-secret) sign-method or omits the key pair, so whoever reads the secret can '
          'mint tokens for any user.', 'Use sign-method=RS256/PS256/ES256 with a key pair readable only by etcd.'),
    _rule('OEX-033', 'auth', 'critical', 'root user without password', 'CWE-521', 'T1078.001', 'The root user was created '
          'with --no-password (or an empty password). With auth enabled and a password-less root, only CN-mapped '
          'certificates protect the cluster; with password auth any client may try "root" with no password.',
          'etcdctl user passwd root (strong secret from a vault), or keep root cert-only and disable password auth on the '
          'client listener (client-cert-auth + CN mapping).', 'auth'),
    _rule('OEX-034', 'auth', 'critical', 'guest role grants read-write on the whole keyspace', 'CWE-284', 'T1078',
          'Unauthenticated requests run as the guest role. A readwrite permission on "/" or the open-ended key range ["", '
          '<open ended>) means anonymous clients can read and overwrite every key even with auth on.',
          'etcdctl role revoke-permission guest --prefix=true / ; leave guest with no permissions.', 'auth'),
    _rule('OEX-035', 'auth', 'high', 'Non-root role with read-write on the whole keyspace', 'CWE-269', 'T1078',
          'A role other than root holds readwrite on "/" or the full key range — effectively a second root.',
          'Scope the role to the key prefixes the client actually needs.', 'auth'),
    _rule('OEX-036', 'auth', 'medium', 'Too many users hold the root role', 'CWE-250', 'T1078',
          'More than one user is granted the root role, multiplying the credentials that can disable auth, change '
          'membership and defragment/compact the store.', 'Keep root for break-glass only; give services narrowly-scoped '
          'roles.', 'auth'),
    _rule('OEX-037', 'auth', 'medium', 'bcrypt-cost below the recommended minimum', 'CWE-916', 'T1110.002',
          'bcrypt-cost lowers the work factor used to hash etcd user passwords, easing offline cracking of a stolen '
          'data-dir.', 'Leave bcrypt-cost at the default 10 or higher.'),
    _rule('OEX-038', 'auth', 'medium', 'Long auth token lifetime', 'CWE-613', 'T1550.001', 'auth-token-ttl (simple tokens) '
          'or the jwt ttl is longer than the configured maximum.', 'Keep token TTLs at minutes (default 300 s for simple, '
          '10m for jwt).'),
    _rule('OEX-039', 'auth', 'high', 'Role can write Kubernetes registry data (/registry)', 'CWE-284', 'T1078',
          'A non-root role holds write access over /registry — the Kubernetes object store (Secrets, RBAC, Pods). Such a '
          'client bypasses the API server and its admission control entirely.', 'Only the kube-apiserver identity may write '
          '/registry; revoke it from other roles.', 'auth'),
    _rule('OEX-040', 'auth', 'medium', 'Default / test user names present', 'CWE-1392', 'T1078.001',
          'Users such as test, admin, demo, guest or user exist; these are guessed first in password spraying.',
          'Remove unused accounts and name service users after the client they serve.', 'auth'),
    _rule('OEX-041', 'auth', 'pass', 'etcd authentication enabled', '', '', 'etcdctl auth status reports authentication '
          'enabled.', '—', 'auth'),
    _rule('OEX-042', 'secrets', 'high', 'Password or credential stored in clear text', 'CWE-256', 'T1552.001',
          'A password / credential (--password, --user=name:password, ETCDCTL_PASSWORD, ETCD_ROOT_PASSWORD, …) is written '
          'inline in a config, environment file or unit.', 'Load credentials from a 0600 file or secret manager; never '
          'inline them in units or manifests.'),
    _rule('OEX-044', 'auth', 'high', 'Users exist but authentication is not enabled', 'CWE-306', 'T1078',
          'The export lists users / roles, yet auth status is disabled — the RBAC model is configured but not enforced.',
          'Run etcdctl auth enable after verifying root can authenticate.', 'auth'),
    _rule('OEX-045', 'auth', 'medium', 'User without any role', 'CWE-1188', '', 'A user exists with no role; it can only '
          'authenticate and is usually a leftover or a misconfiguration.', 'Delete the user or grant a least-privilege '
          'role.', 'auth'),
    # ── encryption at rest ───────────────────────────────────
    _rule('OEX-050', 'encryption', 'critical', 'Kubernetes Secrets stored unencrypted in etcd (identity first)',
          'CWE-311', 'T1552.007', 'The first provider for secrets in EncryptionConfiguration is identity: new Secrets are '
          'written to etcd as plaintext protobuf. Anyone with an etcd snapshot, data-dir copy or read access to '
          '/registry/secrets gets every service-account token and credential.', 'Put kms (v2), aesgcm, secretbox or aescbc '
          'FIRST; keep identity only as the last (read) fallback, then rewrite secrets: kubectl get secrets -A -o json | '
          'kubectl replace -f -.', 'encryption'),
    _rule('OEX-051', 'encryption', 'high', 'EncryptionConfiguration does not cover secrets', 'CWE-311', 'T1552.007',
          'No resources entry lists "secrets" (or "*.*"), so Secrets keep the default identity storage.',
          'Add resources: [secrets] (and configmaps if sensitive) with a real provider first.', 'encryption'),
    _rule('OEX-052', 'apiserver', 'high', 'kube-apiserver has no --encryption-provider-config', 'CWE-311', 'T1552.007',
          'The API-server manifest does not configure encryption at rest, so every Secret is stored in etcd in plaintext.',
          'Create an EncryptionConfiguration and pass --encryption-provider-config (mounted read-only, 0600).', 'apiserver'),
    _rule('OEX-053', 'encryption', 'low', 'aescbc provider in use', 'CWE-327', 'T1552.007', 'aescbc is vulnerable to '
          'padding-oracle attacks and is no longer recommended by Kubernetes.', 'Prefer kms v2 (envelope encryption with an '
          'external KMS) or secretbox.', 'encryption'),
    _rule('OEX-054', 'encryption', 'high', 'Weak or malformed encryption key', 'CWE-326', 'T1552.007',
          'A provider key does not decode to 32 bytes (16/24 for aescbc/aesgcm) or has very low entropy.',
          'Generate keys with head -c 32 /dev/urandom | base64.', 'encryption'),
    _rule('OEX-055', 'encryption', 'high', 'EncryptionConfiguration readable by other users', 'CWE-732', 'T1552.001',
          'The file holding the data-encryption keys is group/world-readable; a local user can decrypt every Secret from an '
          'etcd snapshot.', 'chown root:root and chmod 0600 the EncryptionConfiguration.', 'encryption'),
    _rule('OEX-056', 'encryption', 'medium', 'KMS v1 provider (deprecated)', 'CWE-1104', '', 'kms apiVersion v1 is '
          'deprecated since Kubernetes 1.28 and is slower and less robust than v2.', 'Migrate to kms apiVersion: v2.', 'encryption'),
    _rule('OEX-057', 'encryption', 'pass', 'Secrets encrypted at rest with a strong provider', '', '',
          'A non-identity provider is first for secrets.', '—', 'encryption'),
    _rule('OEX-059', 'apiserver', 'high', 'kube-apiserver talks to etcd over http', 'CWE-319', 'T1040',
          '--etcd-servers contains an http:// URL; every Kubernetes object, including Secrets, crosses the network in clear '
          'text.', 'Use https:// etcd servers with --etcd-cafile, --etcd-certfile, --etcd-keyfile.', 'apiserver'),
    _rule('OEX-060', 'apiserver', 'high', 'kube-apiserver missing etcd client certificate flags', 'CWE-295', 'T1557',
          '--etcd-cafile / --etcd-certfile / --etcd-keyfile are missing so the API server cannot do mutual TLS with etcd.',
          'Configure all three flags with the apiserver-etcd-client certificate.', 'apiserver'),
    # ── exposure ─────────────────────────────────────────────
    _rule('OEX-061', 'exposure', 'high', 'pprof profiling endpoints enabled', 'CWE-215', 'T1082',
          'enable-pprof exposes /debug/pprof on the client listener — heap dumps can contain keys, values and tokens, and '
          'CPU profiles can be abused for denial of service.', 'Set enable-pprof: false in production.'),
    _rule('OEX-062', 'exposure', 'medium', 'Debug logging enabled', 'CWE-532', 'T1005', 'log-level debug (or the legacy '
          '--debug) logs request details including key names and, in some versions, request bodies.',
          'Use log-level: info (or warn).'),
    _rule('OEX-063', 'exposure', 'high', 'Metrics / health endpoint on network-facing plaintext http', 'CWE-200', 'T1046',
          'listen-metrics-urls serves /metrics and /health over http on a non-loopback interface, disclosing cluster '
          'topology, key counts, sizes and request patterns without authentication.', 'Bind listen-metrics-urls to '
          '127.0.0.1 or serve it over https with client auth.'),
    _rule('OEX-065', 'exposure', 'medium', 'CORS allows any origin', 'CWE-942', 'T1189', 'cors: * lets any web page a '
          'browser visits issue requests to the etcd HTTP API.', 'Remove cors or list exact trusted origins.'),
    _rule('OEX-067', 'exposure', 'medium', 'Legacy v2 API enabled', 'CWE-1104', 'T1190', 'enable-v2 / '
          'experimental-enable-v2v3 exposes the deprecated v2 keys API, which has a separate, weaker auth model and is '
          'removed in etcd 3.6.', 'Set enable-v2: false and migrate clients to v3.'),
    # ── storage / ops ────────────────────────────────────────
    _rule('OEX-071', 'storage', 'high', 'unsafe-no-fsync enabled', 'CWE-1188', 'T1485', 'unsafe-no-fsync disables fsync of '
          'the WAL; a power loss or crash can lose committed writes and corrupt the member.', 'Remove unsafe-no-fsync (it '
          'is for tests only).'),
    _rule('OEX-072', 'storage', 'high', 'force-new-cluster set in persistent configuration', 'CWE-1188', 'T1485',
          'force-new-cluster discards membership and forces a single-member cluster on every restart, risking split brain '
          'and data loss.', 'Use --force-new-cluster only once during disaster recovery and remove it immediately.'),
    _rule('OEX-073', 'storage', 'low', 'Backend quota not explicitly sized', 'CWE-770', 'T1499',
          'quota-backend-bytes is unset or 0 (2 GiB default). An attacker or a runaway client can fill the store and raise '
          'the NOSPACE alarm, making the cluster read-only.', 'Set quota-backend-bytes deliberately (2–8 GiB) and alert on '
          'db size.'),
    _rule('OEX-074', 'storage', 'medium', 'Backend quota above the recommended maximum', 'CWE-770', 'T1499',
          'quota-backend-bytes is larger than 8 GiB, the upstream-recommended maximum; large backends slow snapshots, '
          'defrag and member recovery.', 'Keep quota-backend-bytes ≤ 8 GiB.'),
    _rule('OEX-075', 'storage', 'medium', 'Auto-compaction disabled', 'CWE-400', 'T1499', 'auto-compaction-retention is '
          'unset/0, so history grows until the quota is exhausted (unless an external client such as kube-apiserver '
          'compacts).', 'Set auto-compaction-mode: periodic and auto-compaction-retention: 1h (or rely on documented '
          'external compaction).'),
    _rule('OEX-076', 'storage', 'low', 'Experimental feature flags enabled', 'CWE-758', '', 'experimental-* flags are '
          'unsupported, may change semantics between minor releases and are not covered by stability guarantees.',
          'Remove experimental flags unless required by a documented upgrade path.'),
    _rule('OEX-077', 'storage', 'low', 'Initial corruption check not enabled', 'CWE-354', 'T1565.001',
          'experimental-initial-corrupt-check (initial-corrupt-check in 3.6) is off; a member with a divergent db can join '
          'and serve inconsistent data.', 'Enable the initial corruption check and compact-hash-check.'),
    _rule('OEX-078', 'storage', 'medium', 'strict-reconfig-check disabled', 'CWE-1188', 'T1489',
          'strict-reconfig-check: false lets a membership change break quorum.', 'Keep strict-reconfig-check: true.'),
    # ── backup / data-dir ────────────────────────────────────
    _rule('OEX-082', 'backup', 'high', 'data-dir permissions not 0700', 'CWE-732', 'T1005', 'etcd requires its data-dir to '
          'be 0700; looser permissions let local users read the bbolt db and WAL — the entire keyspace, including '
          'unencrypted Secrets.', 'chown -R etcd:etcd <data-dir> && chmod 0700 <data-dir>.'),
    _rule('OEX-083', 'backup', 'high', 'Database / WAL file readable by other users', 'CWE-732', 'T1005',
          'member/snap/db or a WAL file is world-readable.', 'chmod 0600 the file and 0700 its directories.'),
    _rule('OEX-084', 'backup', 'critical', 'etcd snapshot backup world-readable', 'CWE-732', 'T1005',
          'An etcdctl snapshot (*.db / *.snapshot) is readable by every local user — a complete copy of the cluster state, '
          'including Kubernetes Secrets and etcd user password hashes.', 'chmod 0600 snapshots, store them in a 0700 '
          'directory, encrypt off-host copies (age/gpg/KMS).', 'backup'),
    _rule('OEX-085', 'backup', 'medium', 'etcd snapshot backup group-readable', 'CWE-732', 'T1005',
          'A snapshot file is readable by its group.', 'chmod 0600 snapshots.', 'backup'),
    _rule('OEX-086', 'backup', 'high', 'Backup directory accessible by other users', 'CWE-732', 'T1005',
          'The directory holding etcd snapshots is world-listable / traversable or group-writable.',
          'chmod 0700 the backup directory.', 'backup'),
    _rule('OEX-087', 'backup', 'medium', 'wal-dir permissions not 0700', 'CWE-732', 'T1005', 'The dedicated WAL directory '
          'is accessible to group / others.', 'chmod 0700 <wal-dir>.'),
    _rule('OEX-088', 'backup', 'low', 'Unencrypted snapshot backups', 'CWE-311', 'T1530', 'Plain *.db snapshots were found '
          'without a matching encrypted copy (.gpg/.age/.enc).', 'Encrypt snapshots before they leave the host.', 'backup'),
    # ── runtime ──────────────────────────────────────────────
    _rule('OEX-090', 'runtime', 'medium', 'etcd service runs as root', 'CWE-250', 'T1068', 'The systemd unit has no User= '
          '(or User=root); a remote code execution in etcd yields root.', 'Run etcd as a dedicated etcd user (User=etcd, '
          'Group=etcd).'),
    _rule('OEX-091', 'runtime', 'low', 'systemd unit lacks sandboxing', 'CWE-693', 'T1611', 'NoNewPrivileges / '
          'ProtectSystem / PrivateTmp are not set for the etcd service.', 'Add NoNewPrivileges=yes, ProtectSystem=strict, '
          'ReadWritePaths=<data-dir>, PrivateTmp=yes.'),
    _rule('OEX-092', 'runtime', 'medium', 'etcd static pod runs privileged', 'CWE-250', 'T1611',
          'securityContext.privileged: true gives the etcd container full host access.', 'Remove privileged; etcd needs no '
          'extra capabilities.'),
    _rule('OEX-093', 'runtime', 'low', 'etcd image not pinned', 'CWE-1357', 'T1195.002', 'The static-pod image uses :latest '
          'or no tag/digest.', 'Pin the image to an exact version or digest.'),
    # ── perms / secrets / hygiene ────────────────────────────
    _rule('OEX-095', 'perms', 'medium', 'Configuration holding secrets is world-readable', 'CWE-732', 'T1552.001',
          'A file that stores inline credentials is readable by every local user.', 'chmod 0600 / 0640 root:etcd.'),
    _rule('OEX-096', 'perms', 'high', 'Configuration file writable by other users', 'CWE-732', 'T1543.002',
          'Any local user can change etcd flags (e.g. switch off client-cert-auth) or the unit command line.',
          'chmod 0644 (or 0640) owned by root.'),
    _rule('OEX-100', 'parser', 'info', 'Parse error', '', '', 'The file could not be fully parsed.',
          'Fix the syntax; findings for this file may be incomplete.'),
    _rule('OEX-101', 'parser', 'low', 'Duplicate key', 'CWE-1188', '', 'A key appears more than once; the last value wins, '
          'which hides earlier intent.', 'Remove the duplicate.'),
    _rule('OEX-102', 'parser', 'low', 'Unknown / misspelt etcd option', 'CWE-1188', '', 'An option is not a known etcd flag '
          'but is close to a security-relevant one — it is silently ignored (YAML) or aborts startup (flags).',
          'Correct the spelling.'),
    _rule('OEX-103', 'parser', 'info', 'File audited', '', '', 'Summary of the parsed file.', '—'),
    _rule('OEX-104', 'parser', 'info', 'Internal check error', '', '', 'A check raised an unexpected error; other checks '
          'continued.', 'Report the issue with the input file.'),
    _rule('OEX-105', 'parser', 'info', 'File could not be read', '', '', 'I/O error reading a file.',
          'Check path and permissions.'),
    _rule('OEX-106', 'client', 'pass', 'Client transport hardened (https + client-cert-auth)', '', '',
          'All client listeners use TLS with mandatory client certificates.', '—'),
    _rule('OEX-107', 'peer', 'pass', 'Peer transport hardened (https + peer mTLS)', '', '', 'All peer listeners use TLS '
          'with mandatory peer certificates.', '—'),
    _rule('OEX-108', 'auth', 'info', 'Verify RBAC state with etcdctl', '', '', 'Authentication state is runtime data, not '
          'configuration. Export it with: etcdctl auth status; etcdctl user list; etcdctl user get root; etcdctl role get '
          'guest — and feed the text to OEtcdX.', '—'),
])

def finding(rule_id: str, detail: str = "", evidence: str = "", file: str = "",
            line: int = 0, severity: Optional[str] = None, title: Optional[str] = None
            ) -> Dict[str, Any]:
    r = RULES.get(rule_id, {"category": "parser", "severity": "info", "title": rule_id,
                            "cwe": "", "mitre": "", "remediation": "", "description": ""})
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rule_id, "category": r["category"], "severity": sev,
        "title": title or r["title"], "detail": detail or r["description"],
        "fix": r["remediation"], "cwe": r["cwe"], "mitre": r["mitre"],
        "evidence": evidence, "file": file, "line": int(line or 0),
    }
