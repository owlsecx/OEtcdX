from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# YAML SUBSET PARSER  (stdlib only)
# ═══════════════════════════════════════════════════════════════


class ParseError(Exception):
    def __init__(self, msg: str, line: int = 0) -> None:
        super().__init__(msg)
        self.msg = msg
        self.line = line

def yaml_scalar(v: str) -> Any:
    v = v.strip()
    if not v:
        return None
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        inner = v[1:-1]
        if v[0] == '"':
            inner = inner.replace('\\"', '"').replace("\\n", "\n").replace("\\t", "\t").replace("\\\\", "\\")
        else:
            inner = inner.replace("''", "'")
        return inner
    if v.startswith("[") and v.endswith("]"):
        return [yaml_scalar(x) for x in _flow_split(v[1:-1]) if x.strip()]
    if v.startswith("{") and v.endswith("}"):
        out: Dict[str, Any] = {}
        for part in _flow_split(v[1:-1]):
            if ":" in part:
                k, val = part.split(":", 1)
                out[str(yaml_scalar(k))] = yaml_scalar(val)
        return out
    low = v.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~"):
        return None
    if re.fullmatch(r"[-+]?\d+", v):
        try:
            return int(v)
        except ValueError:
            return v
    if re.fullmatch(r"[-+]?\d+\.\d+([eE][-+]?\d+)?", v):
        return float(v)
    return v

def _flow_split(s: str) -> List[str]:
    """Split a flow collection body on top-level commas, honouring quotes and nesting."""
    out: List[str] = []
    buf: List[str] = []
    depth = 0
    q = ""
    for ch in s:
        if q:
            buf.append(ch)
            if ch == q:
                q = ""
            continue
        if ch in "'\"":
            q = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    if "".join(buf).strip():
        out.append("".join(buf).strip())
    return out

def _yaml_strip_comment(s: str) -> str:
    out: List[str] = []
    q = ""
    for i, ch in enumerate(s):
        if q:
            if ch == q:
                q = ""
        elif ch in "'\"" and (i == 0 or s[i - 1] in " \t:-[{,"):
            q = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()

_YAML_KEY_RE = re.compile(r"^(\"[^\"]*\"|'[^']*'|[^\s'\"#][^#]*?)\s*:(?:\s+(.*)|$)")

class YamlLine:
    __slots__ = ("indent", "text", "ln", "raw")

    def __init__(self, indent: int, text: str, ln: int, raw: str) -> None:
        self.indent = indent
        self.text = text
        self.ln = ln
        self.raw = raw

class YamlParser:
    """Recursive-descent parser over pre-tokenised logical lines."""

    def __init__(self, lines: List[YamlLine], all_raw: List[str]) -> None:
        self.L = lines
        self.raw = all_raw
        self.i = 0
        self.lines: Dict[str, int] = {}
        self.dups: List[Tuple[str, int]] = []

    def parse(self) -> Any:
        if not self.L:
            return {}
        v = self.node(self.L[0].indent, "")
        if self.i < len(self.L):
            ln = self.L[self.i]
            raise ParseError("unexpected indentation: " + ln.text[:40], ln.ln)
        return v

    def node(self, indent: int, path: str) -> Any:
        ln = self.L[self.i]
        if ln.text == "-" or ln.text.startswith("- "):
            return self.seq(ln.indent, path)
        if _YAML_KEY_RE.match(ln.text) and not ln.text.startswith(("[", "{")):
            return self.mapping(ln.indent, path)
        self.i += 1
        return yaml_scalar(ln.text)

    def block_scalar(self, parent_indent: int, style: str, start_ln: int) -> str:
        """Collect raw lines more indented than the parent for | / > scalars."""
        parts: List[str] = []
        ind: Optional[int] = None
        while self.i < len(self.L) and self.L[self.i].indent > parent_indent:
            ln = self.L[self.i]
            if ind is None:
                ind = ln.indent
            parts.append(" " * max(0, ln.indent - ind) + ln.raw.strip())
            self.i += 1
        if style.startswith(">"):
            return " ".join(parts) + ("\n" if not style.endswith("-") else "")
        return "\n".join(parts) + ("\n" if not style.endswith("-") else "")

    def value_after_key(self, indent: int, val: Optional[str], path: str, key_ln: int) -> Any:
        if val is not None and val.strip() and not val.strip().startswith(("|", ">")):
            v = val.strip()
            if v.startswith(("&", "!")) and " " in v:     # anchors / tags: ignore the marker
                v = v.split(" ", 1)[1]
            return yaml_scalar(v)
        if val is not None and val.strip().startswith(("|", ">")):
            return self.block_scalar(indent, val.strip(), key_ln)
        if self.i >= len(self.L):
            return None
        nxt = self.L[self.i]
        if nxt.indent > indent:
            return self.node(nxt.indent, path)
        if nxt.indent == indent and (nxt.text == "-" or nxt.text.startswith("- ")):
            return self.seq(indent, path)          # Kubernetes style: list at key indent
        return None

    def mapping(self, indent: int, path: str) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        while self.i < len(self.L):
            ln = self.L[self.i]
            if ln.indent < indent:
                break
            if ln.indent > indent:
                raise ParseError("bad indentation: " + ln.text[:40], ln.ln)
            if ln.text == "-" or ln.text.startswith("- "):
                break
            m = _YAML_KEY_RE.match(ln.text)
            if not m:
                raise ParseError("cannot parse YAML line: " + ln.text[:40], ln.ln)
            key = str(yaml_scalar(m.group(1)) if m.group(1)[0] in "'\"" else m.group(1).strip())
            kp = (path + "." + key) if path else key
            if key in out:
                self.dups.append((kp, ln.ln))
            self.lines[kp] = ln.ln
            self.i += 1
            out[key] = self.value_after_key(indent, m.group(2), kp, ln.ln)
        return out

    def seq(self, indent: int, path: str) -> List[Any]:
        out: List[Any] = []
        while self.i < len(self.L):
            ln = self.L[self.i]
            if ln.indent != indent or not (ln.text == "-" or ln.text.startswith("- ")):
                break
            ip = path + "[" + str(len(out)) + "]"
            self.lines[ip] = ln.ln
            rest = ln.text[1:]
            stripped = rest.lstrip(" ")
            if not stripped:
                self.i += 1
                if self.i < len(self.L) and self.L[self.i].indent > indent:
                    out.append(self.node(self.L[self.i].indent, ip))
                else:
                    out.append(None)
                continue
            child_indent = indent + 1 + (len(rest) - len(stripped))
            if (_YAML_KEY_RE.match(stripped) and not stripped.startswith(("[", "{", "'", '"'))) or \
                    stripped.startswith("- "):
                # re-enter with the inline content as a virtual line at the child indent
                self.L[self.i] = YamlLine(child_indent, stripped, ln.ln, stripped)
                out.append(self.node(child_indent, ip))
            elif stripped.startswith(("|", ">")):
                self.i += 1
                out.append(self.block_scalar(indent, stripped, ln.ln))
            else:
                self.i += 1
                out.append(yaml_scalar(stripped))
        return out

def parse_yaml(text: str) -> Tuple[List[Any], Dict[str, int], List[Tuple[str, int]]]:
    """Parse a (multi-document) YAML stream. Returns (documents, key→line, duplicates).
    Line keys of document n>0 are prefixed with '#n.'."""
    docs: List[Any] = []
    all_lines: Dict[str, int] = {}
    all_dups: List[Tuple[str, int]] = []
    raw = text.splitlines()
    chunks: List[List[YamlLine]] = [[]]
    for ln, r in enumerate(raw, 1):
        if r.strip() in ("---", "...") or r.startswith("--- "):
            chunks.append([])
            continue
        s = _yaml_strip_comment(r.replace("\t", "  "))
        if not s.strip() or s.lstrip().startswith("%"):
            continue
        indent = len(s) - len(s.lstrip(" "))
        chunks[-1].append(YamlLine(indent, s.strip(), ln, r))
    for n, ch in enumerate(c for c in chunks if c):
        p = YamlParser(ch, raw)
        docs.append(p.parse())
        pref = "" if n == 0 else "#" + str(n) + "."
        for k, v in p.lines.items():
            all_lines[pref + k] = v
        all_dups.extend((pref + k, v) for k, v in p.dups)
    return docs, all_lines, all_dups
