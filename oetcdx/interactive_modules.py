from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .identity_constants import __author__, __license__, __version__, __website__
from .audit_scoring import audit_targets, filter_min
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo_selftest import run_demo
from .finding_model import CATEGORIES, KINDS, SEVERITIES, _SEV_PENALTY, sev_label
from .hardened_templates import HARDENED_TEMPLATES, explain_rule
from .path_helpers import Ctx
from .rendering import render_findings, render_result, top_actions
from .rule_catalogue import RULES
from .save_clipboard import _safe_name, offer_clipboard, offer_export, offer_save
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, spinner_run, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False, allow_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not (p.is_file() or (allow_dir and p.is_dir())):
        err("Not found: " + str(p))
        return None
    return p

def _run_and_show(targets: List[Tuple[Path, Optional[str]]], ctx: Ctx, label: str = "") -> None:
    if not targets:
        warn("Nothing to audit.")
        return
    for i, (p, _k) in enumerate(targets, 1):
        print(progress_bar(i, len(targets), label=ctx.display(p)[-40:]), end="\r")
    print()
    res = spinner_run(lambda: audit_targets(targets, ctx), "auditing")
    _show_result(res, label)

def _show_result(res: Dict[str, Any], label: str) -> None:
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

_KIND_HINTS: Dict[str, Tuple[str, str, bool]] = {
    "auto": ("etcd.conf.yml, /etc/default/etcd (ETCD_*), etcd.service, /etc/kubernetes/manifests/etcd.yaml,"
             " kube-apiserver.yaml — the type is detected automatically.", "Path to file or directory", True),
    "auth": ("Text saved from: etcdctl auth status; etcdctl user list; etcdctl user get <u>; etcdctl role get <r>"
             " (concatenate them into one file).", "Path to etcdctl export", False),
    "encryption": ("The file passed to kube-apiserver --encryption-provider-config.", "Path to "
                   "EncryptionConfiguration", False),
    "backup": ("Directory holding etcdctl snapshot save files (e.g. /var/backups/etcd).", "Backup directory", True),
}

def _module_audit(kind: str) -> None:
    print_header("Audit — " + {"auto": "etcd configuration (auto-detect)"}.get(kind, KINDS.get(kind, kind)))
    h, prompt, allow_dir = _KIND_HINTS[kind]
    hint(h)
    p = _ask_path(prompt, must_dir=(kind == "backup"), allow_dir=allow_dir)
    if p:
        _run_and_show([(p, None if kind == "auto" else kind)], Ctx(None), _safe_name(str(p)))

def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Findings by category")
    keys = list(CATEGORIES)
    opts = {str(i): CATEGORIES[k] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Category")
    if not ch:
        return
    cat = keys[int(ch) - 1]
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[cat])

def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in sorted(RULES.items()):
        rows.append([rid, sev_label(r["severity"]), r["scope"], r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Scope", "Title", "CWE", "ATT&CK"], rows, max_col=56)
    print()
    info(str(len(RULES)) + " rules.")

def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. OEX-050 or 50)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    print(color(txt, C.WHITE))

def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))

def module_hardening_template() -> None:
    print_header("Hardened templates")
    keys = list(HARDENED_TEMPLATES)
    opts = {str(i): HARDENED_TEMPLATES[k][0] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    fname, text = HARDENED_TEMPLATES[keys[int(ch) - 1]]
    print(color(text, C.GREEN))
    offer_save(text, fname)
    offer_clipboard(text)

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 100000:
                        raise ValueError("value must be 1–100000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OEtcdX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline by design: files are only read — never modified, no network, etcd is never contacted.")
    hint("Scope: etcd members, etcdctl RBAC exports, encryption at rest and snapshots. Kubernetes RBAC"
         " objects are out of scope (see OK8sRbac).")
    hint("Secrets (passwords, encryption keys) are always masked unless show_secrets is enabled.")
    hint("Audit only systems you own or are authorised to assess.")
