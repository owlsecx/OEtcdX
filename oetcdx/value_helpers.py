from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit
import ipaddress
import math
import re

from .config import CONFIG
from .knowledge_base import _LEGACY_TLS_RE, _WEAK_CIPHER_RE

# ═══════════════════════════════════════════════════════════════
# VALUE HELPERS
# ═══════════════════════════════════════════════════════════════


def tb(v: Any) -> Optional[bool]:
    """Tri-state boolean: None when unset / unparsable."""
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    s = str(v).strip().lower()
    if s in ("true", "1", "yes", "on", "enabled"):
        return True
    if s in ("false", "0", "no", "off", "disabled", ""):
        return False
    return None

def host_scope(h: str) -> str:
    h = (h or "").strip().strip("[]")
    if not h or h in ("0.0.0.0", "::", "*", "0:0:0:0:0:0:0:0"):
        return "wildcard"
    if h.lower() == "localhost":
        return "loopback"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return "hostname"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "private"
    return "public"

def addr_list(v: Any) -> List[str]:
    if v is None or v is True or v is False:
        return []
    if isinstance(v, list):
        out: List[str] = []
        for x in v:
            out.extend(addr_list(x))
        return out
    return [p for p in re.split(r"[\s,]+", str(v).strip()) if p]

def is_network(h: str) -> bool:
    return host_scope(h) not in ("loopback",)

def parse_url(u: str) -> Tuple[str, str, Optional[int]]:
    u = u.strip()
    if u.startswith(("unix://", "unixs://", "unix:", "unixs:")):
        return (u.split(":", 1)[0].lower(), "", None)
    if "://" not in u:
        u = "http://" + u
    try:
        sp = urlsplit(u)
        port: Optional[int] = None
        try:
            port = sp.port
        except ValueError:
            port = None
        host = sp.hostname or ""
        if sp.netloc.startswith("[") and "]" in sp.netloc:
            host = sp.netloc[1:sp.netloc.index("]")]
        return (sp.scheme.lower(), host, port)
    except ValueError:
        return ("?", "", None)

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]

def mask_in_text(s: str) -> str:
    """Mask credentials embedded in a flag / env / command string."""
    s = re.sub(r"(--(?:password|user|pass|token)[= ])([^\s:]+:)?(\S+)",
               lambda m: m.group(1) + (m.group(2) or "") + mask_secret(m.group(3)), s)
    s = re.sub(r"((?:PASSWORD|PASSWD|SECRET|TOKEN)[A-Z_]*=)(\S+)", lambda m: m.group(1) + mask_secret(m.group(2)), s)
    return s

def is_reference(v: Any) -> bool:
    s = str(v or "").strip()
    return bool(re.match(r"^(\$\{|\$\(|\$[A-Z_]|\{\{|file:|@|vault:|<)", s))

def entropy_bits(b: bytes) -> float:
    if not b:
        return 0.0
    freq: Dict[int, int] = {}
    for x in b:
        freq[x] = freq.get(x, 0) + 1
    return -sum((c / len(b)) * math.log2(c / len(b)) for c in freq.values()) * len(b)

def tls_version_weak(v: Any) -> bool:
    s = str(v or "").strip()
    return bool(s) and bool(_LEGACY_TLS_RE.match(s))

def weak_ciphers(v: Any) -> List[str]:
    return [c for c in addr_list(v) if _WEAK_CIPHER_RE.search(c)]

def duration_seconds(v: Any) -> Optional[float]:
    if v is None:
        return None
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return float(v)
    s = str(v).strip().lower()
    if re.fullmatch(r"\d+", s):
        return float(s)
    total, found = 0.0, False
    for num, unit in re.findall(r"(\d+(?:\.\d+)?)(ms|h|m|s|d)", s):
        found = True
        total += float(num) * {"h": 3600, "m": 60, "s": 1, "ms": 0.001, "d": 86400}[unit]
    return total if found else None

def to_int(v: Any) -> Optional[int]:
    try:
        if isinstance(v, bool) or v is None:
            return None
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None
