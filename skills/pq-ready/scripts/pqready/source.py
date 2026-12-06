"""Comment stripping for the languages and config formats the scanner reads.

The scanner matches rules against code with comments blanked out, so prose
in comments never produces findings. String literals are kept, because
algorithm names usually live in strings ("RSA/ECB/OAEPPadding", "RS256").
Blanking replaces characters with spaces and keeps every newline, so offsets
and line numbers stay the same as in the original file.

Comment text is collected per line so the engine can read inline
suppressions ("pq-ready: ignore ...").
"""

import bisect
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


@dataclass
class Spec:
    line_comments: Tuple[str, ...] = ()
    # Where a line comment may start: "anywhere", "line_start" (only
    # whitespace before it) or "after_ws" (line start or after whitespace).
    line_comment_mode: str = "anywhere"
    block_comments: Tuple[Tuple[str, str], ...] = ()
    # (opener, closer, backslash_escapes, multiline)
    strings: Tuple[Tuple[str, str, bool, bool], ...] = ()
    python_docstrings: bool = False
    rust_chars: bool = False
    rust_raw_strings: bool = False
    csharp_verbatim: bool = False
    ruby_block_comments: bool = False
    php_attributes: bool = False


C_STRINGS = (('"', '"', True, False), ("'", "'", True, False))

SPECS: Dict[str, Spec] = {
    "python": Spec(
        line_comments=("#",),
        strings=(('"""', '"""', True, True), ("'''", "'''", True, True)) + C_STRINGS,
        python_docstrings=True,
    ),
    "go": Spec(
        line_comments=("//",),
        block_comments=(("/*", "*/"),),
        strings=(('"', '"', True, False), ("`", "`", False, True), ("'", "'", True, False)),
    ),
    "rust": Spec(
        line_comments=("//",),
        block_comments=(("/*", "*/"),),
        strings=(('"', '"', True, True), ("'", "'", True, False)),
        rust_chars=True,
        rust_raw_strings=True,
    ),
    "javascript": Spec(
        line_comments=("//",),
        block_comments=(("/*", "*/"),),
        strings=(("`", "`", True, True),) + C_STRINGS,
    ),
    "java": Spec(
        line_comments=("//",),
        block_comments=(("/*", "*/"),),
        strings=(('"""', '"""', True, True),) + C_STRINGS,
    ),
    "kotlin": Spec(
        line_comments=("//",),
        block_comments=(("/*", "*/"),),
        strings=(('"""', '"""', False, True),) + C_STRINGS,
    ),
    "csharp": Spec(
        line_comments=("//",),
        block_comments=(("/*", "*/"),),
        strings=(('"""', '"""', False, True),) + C_STRINGS,
        csharp_verbatim=True,
    ),
    "php": Spec(
        line_comments=("//", "#"),
        block_comments=(("/*", "*/"),),
        strings=C_STRINGS,
        php_attributes=True,
    ),
    "ruby": Spec(
        line_comments=("#",),
        strings=C_STRINGS,
        ruby_block_comments=True,
    ),
    # Config formats.
    "nginx": Spec(line_comments=("#",), strings=C_STRINGS),
    "apache": Spec(line_comments=("#",), line_comment_mode="line_start"),
    "caddy": Spec(line_comments=("#",), line_comment_mode="after_ws", strings=(('"', '"', True, False),)),
    "haproxy": Spec(line_comments=("#",), strings=C_STRINGS),
    "ssh": Spec(line_comments=("#",), line_comment_mode="line_start"),
    "dockerfile": Spec(line_comments=("#",), line_comment_mode="line_start"),
    "hash": Spec(line_comments=("#",), line_comment_mode="after_ws"),
    "xml": Spec(block_comments=(("<!--", "-->"),)),
    "none": Spec(),
}

_RUST_CHAR = re.compile(r"'(?:[^'\\\n]|\\(?:[nrt0'\"\\]|x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}))'")
_RUST_RAW = re.compile(r'b?r(#*)"')
_RUBY_BEGIN = re.compile(r"^=begin\b.*?^=end\b[^\n]*", re.M | re.S)


@dataclass
class Stripped:
    text: str  # same length as the original, comments blanked
    comments: Dict[int, List[str]] = field(default_factory=dict)  # 1-based line -> comment texts
    strings: List[Tuple[int, int]] = field(default_factory=list)  # (start, end) offsets of string literals

    def in_string(self, offset: int) -> bool:
        """True when offset is strictly inside a string literal (after its opening quote)."""
        i = bisect.bisect_right(self.strings, (offset, float("inf"))) - 1
        return i >= 0 and self.strings[i][0] < offset < self.strings[i][1]


def _blank(s: str) -> str:
    return re.sub(r"[^\n]", " ", s)


def _opener_regex(spec: Spec) -> Optional["re.Pattern[str]"]:
    parts = []
    for tok in spec.line_comments:
        esc = re.escape(tok)
        if spec.line_comment_mode == "line_start":
            parts.append(r"(?P<lc_%d>^[ \t]*%s)" % (len(parts), esc))
        elif spec.line_comment_mode == "after_ws":
            parts.append(r"(?P<lc_%d>(?:^|(?<=[ \t]))%s)" % (len(parts), esc))
        else:
            parts.append(r"(?P<lc_%d>%s)" % (len(parts), esc))
    for opener, _ in spec.block_comments:
        parts.append(r"(?P<bc_%d>%s)" % (len(parts), re.escape(opener)))
    if spec.rust_raw_strings:
        parts.append(r"(?P<rawstr>\bb?r#*\")")
    if spec.csharp_verbatim:
        parts.append(r"(?P<verbatim>(?:\$@|@\$|@)\")")
    # Longer string openers first so """ wins over ".
    for opener, _, _, _ in sorted(spec.strings, key=lambda s: -len(s[0])):
        parts.append(r"(?P<st_%d>%s)" % (len(parts), re.escape(opener)))
    if not parts:
        return None
    return re.compile("|".join(parts), re.M)


_OPENER_CACHE: Dict[str, Optional["re.Pattern[str]"]] = {}


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def strip(text: str, lang: str) -> Stripped:
    spec = SPECS.get(lang, SPECS["none"])
    if lang not in _OPENER_CACHE:
        _OPENER_CACHE[lang] = _opener_regex(spec)
    opener_re = _OPENER_CACHE[lang]
    out: List[str] = []
    comments: Dict[int, List[str]] = {}
    pos = 0
    n = len(text)

    def add_comment(start: int, body: str) -> None:
        comments.setdefault(_line_of(text, start), []).append(body)

    if spec.ruby_block_comments:
        # =begin/=end blocks are rare; blank them up front.
        def repl(m: "re.Match[str]") -> str:
            add_comment(m.start(), m.group(0))
            return _blank(m.group(0))

        text_for_scan = _RUBY_BEGIN.sub(repl, text)
    else:
        text_for_scan = text

    if opener_re is None:
        return Stripped(text_for_scan, comments)
    spans: List[Tuple[int, int]] = []

    src = text_for_scan
    string_specs = {}
    for opener, closer, esc, multi in spec.strings:
        string_specs[opener] = (closer, esc, multi)
    block_specs = dict(spec.block_comments)

    while pos < n:
        m = opener_re.search(src, pos)
        if not m:
            out.append(src[pos:])
            break
        kind = m.lastgroup or ""
        start = m.start()
        tok = m.group(0)
        out.append(src[pos:start])
        if kind.startswith("lc_"):
            if spec.php_attributes and tok.endswith("#") and src.startswith("#[", m.end() - 1):
                out.append(tok)
                pos = m.end()
                continue
            end = src.find("\n", start)
            if end == -1:
                end = n
            add_comment(start, src[start:end].strip())
            out.append(_blank(src[start:end]))
            pos = end
        elif kind.startswith("bc_"):
            closer = block_specs[tok]
            end = src.find(closer, m.end())
            end = n if end == -1 else end + len(closer)
            add_comment(start, src[start:end])
            out.append(_blank(src[start:end]))
            pos = end
        elif kind == "rawstr":
            rm = _RUST_RAW.match(src, start)
            hashes = rm.group(1) if rm else ""
            closer = '"' + hashes
            end = src.find(closer, m.end())
            end = n if end == -1 else end + len(closer)
            out.append(src[start:end])
            spans.append((start, end))
            pos = end
        elif kind == "verbatim":
            # C# verbatim string: "" is an escaped quote, no backslash escapes.
            i = m.end()
            while i < n:
                j = src.find('"', i)
                if j == -1:
                    i = n
                    break
                if src.startswith('""', j):
                    i = j + 2
                    continue
                i = j + 1
                break
            out.append(src[start:i])
            spans.append((start, i))
            pos = i
        else:
            closer, esc, multi = string_specs[tok]
            if tok == "'" and spec.rust_chars:
                cm = _RUST_CHAR.match(src, start)
                if not cm:  # a lifetime such as 'a, not a char literal
                    out.append(tok)
                    pos = m.end()
                    continue
                out.append(cm.group(0))
                spans.append((start, cm.end()))
                pos = cm.end()
                continue
            end = _find_string_end(src, m.end(), closer, esc, multi)
            literal = src[start:end]
            if spec.python_docstrings and tok in ('"""', "'''") and _is_docstring(src, start):
                add_comment(start, literal)
                out.append(_blank(literal))
            else:
                out.append(literal)
                spans.append((start, end))
            pos = end
    return Stripped("".join(out), comments, spans)


def _find_string_end(src: str, i: int, closer: str, esc: bool, multi: bool) -> int:
    n = len(src)
    while i < n:
        c = src[i]
        if esc and c == "\\":
            i += 2
            continue
        if c == "\n" and not multi:
            return i  # unterminated single-line string: stop at end of line
        if src.startswith(closer, i):
            return i + len(closer)
        i += 1
    return n


def _is_docstring(src: str, start: int) -> bool:
    """A triple-quoted string that is the first token on its line and follows
    a line ending in ':' (def/class) or starts the module."""
    line_start = src.rfind("\n", 0, start) + 1
    if src[line_start:start].strip():
        return False
    prev = src[:line_start].rstrip()
    if not prev:
        return True
    last_line = prev[prev.rfind("\n") + 1:]
    # Drop a trailing comment on the previous line before checking for ':'.
    code = last_line.split("#", 1)[0].rstrip()
    return code.endswith(":")
