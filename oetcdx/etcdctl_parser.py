from __future__ import annotations

from typing import Any, Dict, List, Optional, Set
import re

from .flag_env_parsers import _split_cmd

# ═══════════════════════════════════════════════════════════════
# etcdctl EXPORT PARSER  (auth status / user list)
# ═══════════════════════════════════════════════════════════════


_FULL_RANGE_RE = re.compile(r"^\[\s*,\s*<open ended>\s*\)$|^\(prefix\s*/?\s*\)$|^\[\s*/\s*,\s*0\s*\)$")

def _perm_is_full(raw: str) -> bool:
    s = raw.strip()
    if _FULL_RANGE_RE.match(s):
        return True
    m = re.search(r"\(prefix\s+([^)]*)\)", s)
    if m and m.group(1).strip() in ("/", "", "''", '""'):
        return True
    if s in ("/", "''", '""', "[, <open ended>)", "<open ended>"):
        return True
    m = re.match(r"^\[\s*(/?)\s*,\s*(<open ended>|0|\\x00)\s*\)", s)
    return bool(m)

def _perm_covers(raw: str, prefix: str) -> bool:
    s = raw.strip()
    if _perm_is_full(s):
        return True
    m = re.search(r"\(prefix\s+([^)]*)\)", s)
    key = m.group(1).strip() if m else s.strip("[]() ").split(",")[0].strip()
    return bool(key) and (prefix.startswith(key) or key.startswith(prefix))

_ETCDCTL_VALUE_OPTS: Set[str] = {"user", "password", "endpoints", "cacert", "cert", "key", "w", "write-out",
                                  "dial-timeout", "command-timeout", "discovery-srv", "keepalive-time"}

def parse_etcdctl(text: str) -> Dict[str, Any]:
    """Tolerant state machine over concatenated etcdctl outputs."""
    st: Dict[str, Any] = {"auth": None, "auth_ln": 0, "auth_rev": None, "users": {}, "roles": {},
                          "user_list": [], "role_list": [], "nopass": {}, "lines": {}}
    mode = ""
    cur_role: Optional[str] = None
    cur_perm = ""
    last_cmd = ""
    for ln, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s:
            continue
        m = re.match(r"^(?:\$|#)?\s*(?:sudo\s+)?(?:\S*/)?etcdctl\b(.*)$", s)
        if m:
            last_cmd = m.group(1)
            args = _split_cmd(last_cmd)
            words: List[str] = []
            skip = False
            for a in args:
                if skip:
                    skip = False
                    continue
                if a.startswith("-"):
                    skip = "=" not in a and a.lstrip("-") in _ETCDCTL_VALUE_OPTS
                    continue
                words.append(a)
            mode = " ".join(words[:2])
            cur_role = None
            if words[:2] == ["user", "add"] and len(words) >= 3:
                uname = words[2].split(":", 1)[0]
                pw_empty = (":" in words[2] and words[2].split(":", 1)[1] == "")
                if "--no-password" in args or pw_empty:
                    st["nopass"][uname] = ln
                st["users"].setdefault(uname, {"roles": [], "ln": ln})
                st["lines"]["user:" + uname] = ln
            if words[:2] == ["user", "grant-role"] and len(words) >= 4:
                st["users"].setdefault(words[2], {"roles": [], "ln": ln})["roles"].append(words[3])
            if words[:2] == ["role", "grant-permission"] and len(words) >= 5:
                rname, ptype, key = words[2], words[3].lower(), words[4]
                if "--prefix" in args or "--prefix=true" in args:
                    key = "(prefix " + key + ")"
                if "--from-key" in args or "--from-key=true" in args:
                    key = "[" + key + ", <open ended>)"
                r = st["roles"].setdefault(rname, {"read": [], "write": [], "ln": ln})
                if ptype in ("read", "readwrite"):
                    r["read"].append(key)
                if ptype in ("write", "readwrite"):
                    r["write"].append(key)
            if words[:2] == ["auth", "enable"]:
                st["auth"] = True if st["auth"] is None else st["auth"]
                st["auth_ln"] = st["auth_ln"] or ln
            continue
        m = re.match(r"^Authentication\s+(?:Status|Enabled)\s*:\s*(\S+)", s, re.I)
        if m:
            st["auth"] = m.group(1).lower() in ("true", "enabled", "on")
            st["auth_ln"] = ln
            continue
        m = re.match(r"^AuthRevision\s*:\s*(\d+)", s, re.I)
        if m:
            st["auth_rev"] = int(m.group(1))
            continue
        m = re.match(r"^User\s*:\s*(\S+)", s)
        if m:
            cur_user = m.group(1)
            st["users"].setdefault(cur_user, {"roles": [], "ln": ln})["listed_only"] = False
            st["lines"]["user:" + cur_user] = ln
            mode = "user get " + cur_user
            continue
        m = re.match(r"^Roles\s*:\s*(.*)$", s)
        if m and mode.startswith("user get "):
            u = mode.split(" ", 2)[2]
            st["users"][u]["roles"] = [x for x in re.split(r"[\s,]+", m.group(1)) if x]
            continue
        m = re.match(r"^(?:Password|Options?|no-password)\s*:\s*(.*)$", s, re.I)
        if m and mode.startswith("user get "):
            u = mode.split(" ", 2)[2]
            val = m.group(1).strip().lower()
            if val in ("", "<none>", "none", "no-password", "true", "nopassword", "empty") or "no-password" in val:
                st["nopass"][u] = ln
            continue
        m = re.match(r"^Role\s+(\S+)$", s)
        if m:
            cur_role = m.group(1)
            st["roles"].setdefault(cur_role, {"read": [], "write": [], "ln": ln})
            st["lines"]["role:" + cur_role] = ln
            cur_perm = ""
            mode = "role get"
            continue
        m = re.match(r"^KV\s+(Read|Write)\s*:\s*(.*)$", s, re.I)
        if m and cur_role:
            cur_perm = m.group(1).lower()
            if m.group(2).strip():
                st["roles"][cur_role][cur_perm].append(m.group(2).strip())
            continue
        if cur_role and cur_perm and (raw.startswith(("\t", " ")) or s.startswith(("[", "(", "/"))):
            st["roles"][cur_role][cur_perm].append(s)
            continue
        if mode == "user list" and re.fullmatch(r"[A-Za-z0-9_.@:-]+", s):
            st["user_list"].append(s)
            st["users"].setdefault(s, {"roles": [], "ln": ln, "listed_only": True})
            st["lines"]["user:" + s] = st["lines"].get("user:" + s, ln)
            continue
    return st
