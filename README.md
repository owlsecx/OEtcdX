<h1 align="center">🦉 OEtcdX</h1>

<p align="center"><b>etcd Key-Value Store Configuration Auditor</b><br/>
client / peer TLS · mTLS · RBAC · encryption-at-rest · pprof · metrics · snapshots · data-dir</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OEtcdX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY.** Audit etcd configurations only on clusters you own
> or are permitted to assess. OEtcdX is read-only and never connects to etcd.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OEtcdX audits an etcd cluster's configuration **off disk** — it parses the etcd
config (a stdlib YAML-subset parser plus flag / env / systemd-unit parsers) and
optional `etcdctl` export output into a document model, then runs a catalogue of
checks: client and peer transport TLS / mTLS, authentication and RBAC,
client-URL exposure, encryption at rest (Kubernetes `EncryptionConfiguration`),
the kube-apiserver → etcd link, `pprof` / metrics exposure, snapshot / backup
directories, and data-dir / file permissions. Findings map to **CWE** and
**MITRE ATT&CK**, carry a score and an A–F grade, and come with hardened
configuration templates. Reports export to TXT, Markdown, JSON, CSV and SARIF.

## 💭 Why I built this

etcd holds the whole cluster's secrets, yet it's audited by eyeballing a YAML
file and hoping you remember every TLS, RBAC and encryption-at-rest knob. I
wanted one offline tool that parses the real config the way etcd reads it
(file, flags, env, units), knows the full checklist cold, maps each gap to
CWE/ATT&CK, scores it, hands back a hardened template, and emits SARIF for CI —
without ever touching a live cluster.

## ✨ Features

- **Config parsing** — YAML-subset + flag / env / systemd-unit parsers → document model
- **etcdctl export parser** — auth status, user list
- **Transport** — client & peer TLS, mTLS (client-cert-auth), cipher posture
- **Auth** — authentication enabled, RBAC roles & users
- **Encryption at rest** — Kubernetes `EncryptionConfiguration`, provider key lengths
- **Exposure** — client-URL binding, `pprof`, metrics
- **Storage** — snapshot / backup directories, data-dir & file permissions
- **kube-apiserver → etcd** link review
- **CWE + MITRE ATT&CK** mapping, score, A–F grade, hardened templates
- Export: **TXT · Markdown · JSON · CSV · SARIF**
- Interactive menu TUI and a full non-interactive CLI, `--demo` self-test

## 📥 Install

```bash
git clone https://github.com/owlsecx/OEtcdX.git
cd OEtcdX
pip install .          # installs the `OEtcdX` command
# or: python3 -m oetcdx
```

## 🚀 Usage

```bash
OEtcdX                                      # interactive menu
OEtcdX --file /etc/etcd/etcd.conf.yml        # audit a config file
OEtcdX --file etcd.conf --format sarif        # SARIF for CI
OEtcdX --demo --format json                   # self-test on built-in sample
OEtcdX --list-rules                           # show the rule catalogue
```

## 🗂️ Project layout

A Python package (`oetcdx/`): `colour_design_system`, `banner`, `ui_primitives`,
`config`, `finding_model`, `rule_catalogue`, `knowledge_base`, `path_helpers`,
`yaml_parser`, `flag_env_parsers`, `etcdctl_parser`, `value_helpers`,
`document_model`, the check modules (`member_checks`, `etcdctl_checks`,
`encryption_checks`, `kube_link`, `storage_perms`), `audit_helpers`,
`audit_scoring`, `rendering`, `exports`, `save_clipboard`, `hardened_templates`,
`demo_selftest`, `interactive_modules`, `main_menu`, `cli_non_interactive_mode`
and `entry_point`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
