# OEtcdX — etcd Key-Value Store Configuration Auditor
# Audits an etcd cluster off disk and read-only: a YAML-subset parser
# and flag/env/unit parsers build a document model, and an etcdctl
# export parser reads auth status / user lists. Checks client & peer
# transport TLS / mTLS, authentication & RBAC, client-URL exposure,
# encryption at rest (Kubernetes EncryptionConfiguration), the
# kube-apiserver→etcd link, pprof / metrics exposure, snapshot/backup
# directories and data-dir / file permissions. Maps findings to CWE
# and MITRE ATT&CK with a score, an A–F grade, hardened templates and
# TXT / MD / JSON / CSV / SARIF export. Standard library only.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
