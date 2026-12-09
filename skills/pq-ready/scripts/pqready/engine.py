"""Walk a tree read-only, classify files, run the checks and post-process
findings (suppressions, test context, baseline, fingerprints).

The scanner never writes inside the scanned tree, never follows symlinks and
never opens files that look like keys or secrets: those are listed by name
under "not opened" so a person can look at them.
"""

import bisect
import fnmatch
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple

from . import configs, rules, source, versions
from .model import TIER_RANK, Fact, FileResult, Finding, Unchecked

VERSION = "0.1.0"

DEFAULT_EXCLUDE_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", "third_party", "third-party",
    ".venv", "venv", "__pycache__", ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    "dist", "build", "target", ".next", ".nuxt", ".svelte-kit", ".output", ".gradle", ".idea", ".vscode",
    ".terraform", "coverage", "htmlcov", "Pods", ".dart_tool", ".cache", "site-packages",
}
CODE_EXT = {
    ".py": "python", ".pyi": "python", ".go": "go", ".rs": "rust",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "javascript", ".tsx": "javascript", ".mts": "javascript", ".cts": "javascript",
    ".svelte": "javascript", ".vue": "javascript",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".cs": "csharp",
    ".php": "php", ".phtml": "php", ".rb": "ruby", ".rake": "ruby",
}
SETTINGS_EXT = {".yaml", ".yml", ".toml", ".properties", ".sh", ".bash", ".tf", ".hcl", ".ini", ".service"}
TEMPLATE_SUFFIXES = (".template", ".tmpl", ".tpl", ".j2", ".jinja", ".jinja2", ".erb", ".example", ".sample", ".dist")
SECRET_EXT = {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".der", ".crt", ".cer", ".csr", ".p8", ".ppk",
              ".asc", ".gpg", ".kdbx", ".p7b", ".p7c", ".bks"}
SECRET_NAMES = {"credentials", ".netrc", ".pgpass", "secrets.json", "secrets.yaml", "secrets.yml", ".htpasswd"}
SECRET_PREFIXES = ("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "ssh_host_")
# Config files named for secrets, such as secrets.toml, .secrets.prod.yaml or
# credentials.local.json. Other names that only contain the word, such as
# sealed-secrets-controller.yaml or secrets.example.yaml, are read.
SECRET_CONFIG_RE = re.compile(r"^\.?(?:secrets?|credentials?)"
                              r"(?:[._-](?:prod|production|dev|development|local|staging|stage|test|qa|uat|live|private))?"
                              r"\.(?:ya?ml|toml|json|ini|properties|conf|cfg)$")
SECRET_CONFIG_NAMES = {"database.yml", "database.yaml", "vault.yml", "vault.yaml"}
ENV_SAFE_SUFFIXES = (".example", ".sample", ".template", ".dist")
MAX_BYTES = 2 * 1024 * 1024
MAX_LOCK_BYTES = 30 * 1024 * 1024
TEST_DIR_NAMES = {"test", "tests", "__tests__", "spec", "specs", "testdata", "test-data", "fixtures", "e2e", "testing"}
TEST_FILE_RE = re.compile(r"(^test_.*\.py$|_test\.(py|go|rb)$|\.(test|spec)\.[cm]?[jt]sx?$|Tests?\.(java|kt|cs)$|_spec\.rb$|^conftest\.py$)")
SUPPRESS_RE = re.compile(r"pq-ready:\s*ignore\s*\[([^\]]*)\]\s*(.*)")
SUPPRESS_LOOSE = re.compile(r"pq-ready:\s*ignore\b")


@dataclass
class Options:
    excludes: List[str] = field(default_factory=list)
    include_vendored: bool = False
    max_bytes: int = MAX_BYTES
    snippets: bool = False  # keep the redacted source line in each finding


@dataclass
class Report:
    root: str
    files_scanned: int = 0
    findings: List[Finding] = field(default_factory=list)
    facts: List[Fact] = field(default_factory=list)
    unchecked: List[Unchecked] = field(default_factory=list)
    not_opened: List[str] = field(default_factory=list)
    skipped: Dict[str, List[str]] = field(default_factory=dict)
    baseline_used: bool = False
    baseline_absent: int = 0
    real_root: str = ""
    version: str = VERSION


# --------------------------------------------------------------- classification
def _is_secret(name: str) -> bool:
    low = name.lower()
    if low == ".env" or (low.startswith(".env.") and not low.endswith(ENV_SAFE_SUFFIXES)):
        return True
    if low.endswith(".env") and low not in (".env",) and not low.endswith(ENV_SAFE_SUFFIXES):
        return True
    if low in SECRET_NAMES or low in SECRET_CONFIG_NAMES or low.startswith(SECRET_PREFIXES):
        return True
    if SECRET_CONFIG_RE.search(low):
        return True
    return os.path.splitext(low)[1] in SECRET_EXT


def classify(rel: str) -> Optional[Tuple[str, str]]:
    """Return (kind, detail) for files the scanner reads, else None."""
    parts = rel.split("/")
    name = parts[-1]
    low = name.lower()
    parent = parts[-2].lower() if len(parts) > 1 else ""
    if low.startswith(".env") and low.endswith(ENV_SAFE_SUFFIXES):
        return ("settings", "hash")
    for suf in TEMPLATE_SUFFIXES:
        if low.endswith(suf) and len(low) > len(suf):
            low = low[: -len(suf)]
            break
    ext = os.path.splitext(low)[1]
    if low in ("go.mod", "go.work"):
        return ("gomod", "go")
    if low in ("dockerfile", "containerfile") or low.startswith(("dockerfile.", "containerfile.")) or low.endswith(".dockerfile"):
        return ("dockerfile", "dockerfile")
    if low in (".nvmrc", ".node-version"):
        return ("nodever", "")
    if low == ".tool-versions":
        return ("toolversions", "")
    if low == "package.json":
        return ("packagejson", "")
    if low == "cargo.lock":
        return ("cargolock", "")
    if low == "cargo.toml":
        return ("cargotoml", "")
    if (low.startswith("requirements") and ext in (".txt", ".in")) or low in ("pyproject.toml", "poetry.lock", "pipfile.lock", "uv.lock", "pipfile", "setup.cfg"):
        return ("pydeps", "")
    if low == "gemfile.lock":
        return ("gemlock", "")
    if low in ("composer.json", "composer.lock"):
        return ("composer", "")
    if low in ("pom.xml", "build.gradle", "build.gradle.kts", "libs.versions.toml"):
        return ("jvmbuild", "")
    if ext in (".csproj", ".fsproj", ".vbproj") or low == "directory.build.props":
        return ("dotnetproj", "")
    if low == "caddyfile" or low.endswith(".caddyfile") or low.startswith("caddyfile."):
        return ("config", "caddy")
    if low in ("sshd_config", "ssh_config") or parent in ("sshd_config.d", "ssh_config.d"):
        return ("config", "ssh")
    if low == "haproxy.cfg":
        return ("config", "haproxy")
    if low == "main.cf":
        return ("config", "mail")
    if low == "nginx.conf":
        return ("config", "nginx")
    if low in ("httpd.conf", "apache2.conf", "ssl.conf") and parent not in ("nginx",):
        return ("config", "apache")
    if ext in (".conf", ".cfg", ".vhost") or (not ext and parent in ("sites-available", "sites-enabled", "conf.d", "vhosts.d")):
        return ("config", "sniff")
    if ext in CODE_EXT:
        return ("code", CODE_EXT[ext])
    if ext in SETTINGS_EXT:
        return ("settings", "hash")
    return None


def is_test_path(rel: str) -> bool:
    parts = rel.split("/")
    if any(p.lower() in TEST_DIR_NAMES for p in parts[:-1]):
        return True
    return bool(TEST_FILE_RE.search(parts[-1]))


# --------------------------------------------------------------- walking
def walk(root: str, opts: Options, report: Report) -> Iterable[Tuple[str, str, Tuple[str, str]]]:
    root = os.path.abspath(root)
    if os.path.isfile(root):
        rel = os.path.basename(root)
        if os.path.islink(root) or any(fnmatch.fnmatch(rel, g) for g in opts.excludes):
            return
        if _is_secret(rel):
            report.not_opened.append(rel)
            return
        kind = classify(rel)
        if kind:
            yield root, rel, kind
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        rel_dir = "" if rel_dir == "." else rel_dir + "/"
        keep = []
        for d in sorted(dirnames):
            full_rel = rel_dir + d
            if os.path.islink(os.path.join(dirpath, d)):
                continue
            if not opts.include_vendored and d in DEFAULT_EXCLUDE_DIRS:
                report.skipped.setdefault("excluded directory", []).append(full_rel + "/")
                continue
            if any(fnmatch.fnmatch(full_rel, g) or fnmatch.fnmatch(full_rel + "/", g) for g in opts.excludes):
                report.skipped.setdefault("excluded by --exclude", []).append(full_rel + "/")
                continue
            keep.append(d)
        dirnames[:] = keep
        for fn in sorted(filenames):
            rel = rel_dir + fn
            full = os.path.join(dirpath, fn)
            if any(fnmatch.fnmatch(rel, g) for g in opts.excludes):
                continue
            try:
                st = os.lstat(full)
            except OSError as exc:
                report.skipped.setdefault("could not read", []).append("%s (%s)" % (rel, exc.__class__.__name__))
                continue
            if stat.S_ISLNK(st.st_mode):
                continue
            if not stat.S_ISREG(st.st_mode):
                report.skipped.setdefault("not a regular file", []).append(rel)
                continue
            if _is_secret(fn):
                report.not_opened.append(rel)
                continue
            kind = classify(rel)
            if kind:
                yield full, rel, kind


def _read(full: str, rel: str, kind: str, opts: Options, report: Report) -> Optional[str]:
    limit = MAX_LOCK_BYTES if kind in ("cargolock", "pydeps", "gemlock", "composer", "packagejson") else opts.max_bytes
    # O_NOFOLLOW refuses a file swapped for a symlink after walk() checked it;
    # O_NONBLOCK keeps a FIFO from hanging the scan. Size and type come from
    # the open descriptor, not the path.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(full, flags)
    except OSError as exc:
        report.skipped.setdefault("could not read", []).append("%s (%s)" % (rel, exc.__class__.__name__))
        return None
    with os.fdopen(fd, "rb") as fh:
        # O_NOFOLLOW covers only the last path part. If a directory on the way
        # was swapped for a symlink, the real path leaves the scan root.
        # The inode check catches a directory swapped back after the open.
        base = report.real_root or os.path.realpath(report.root)
        real = os.path.realpath(full)
        try:
            st = os.fstat(fh.fileno())
            inside = real == base or real.startswith(base.rstrip(os.sep) + os.sep)
            if inside:
                at_path = os.stat(real)
                inside = (at_path.st_dev, at_path.st_ino) == (st.st_dev, st.st_ino)
        except OSError as exc:
            report.skipped.setdefault("could not read", []).append("%s (%s)" % (rel, exc.__class__.__name__))
            return None
        if not inside:
            report.skipped.setdefault("moved outside the scanned tree", []).append(rel)
            return None
        try:
            if not stat.S_ISREG(st.st_mode):
                report.skipped.setdefault("not a regular file", []).append(rel)
                return None
            if st.st_size > limit:
                report.skipped.setdefault("larger than %d MB" % (limit // (1024 * 1024)), []).append(rel)
                return None
            data = fh.read(limit + 1)
        except OSError as exc:
            report.skipped.setdefault("could not read", []).append("%s (%s)" % (rel, exc.__class__.__name__))
            return None
    if len(data) > limit:
        report.skipped.setdefault("larger than %d MB" % (limit // (1024 * 1024)), []).append(rel)
        return None
    if b"\x00" in data[:8192]:
        report.skipped.setdefault("binary", []).append(rel)
        return None
    text = data.decode("utf-8", errors="replace").replace("\r\n", "\n")
    if kind == "code" and (rel.endswith((".min.js", ".min.mjs")) or _looks_minified(text)):
        report.skipped.setdefault("minified", []).append(rel)
        return None
    return text


def _looks_minified(text: str) -> bool:
    if len(text) < 20000:
        return False
    lines = text.count("\n") + 1
    return len(text) / lines > 400


# --------------------------------------------------------------- per-file checks
class _Lines:
    def __init__(self, text: str) -> None:
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def line(self, offset: int) -> int:
        return bisect.bisect_right(self.starts, offset)

    def col(self, offset: int) -> int:
        return offset - self.starts[self.line(offset) - 1] + 1


_GO_PATTERN_CACHE: Dict[Tuple[str, str], "re.Pattern[str]"] = {}
RUST_USE = re.compile(r"[ \t]*(?:pub(?:\([^)]*\))?\s+)?use\s")
RUST_CFG_TEST = re.compile(r"#\[cfg\((.*?)\)\]\s*")
RUST_ITEM = re.compile(r"(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?(?:(?:async|unsafe|const|extern(?:\s+\"\w+\")?)\s+)*"
                       r"(mod|fn|impl|trait|struct|enum|union|use|const|static|type)\b")


def _requires_test(pred: str) -> bool:
    """`test`, or `all(...)` with a bare `test` and no `not(...)`/`any(...)` around it."""
    pred = re.sub(r'"[^"]*"', '""', pred).strip()
    if pred == "test":
        return True
    if not pred.startswith("all(") or re.search(r"\b(?:not|any)\s*\(", pred):
        return False
    return bool(re.search(r"(?<![\w-])test(?![\w-])", pred[4:]))


def rust_test_ranges(code: str) -> List[Tuple[int, int]]:
    """Line ranges of items under a cfg that requires `test`, for example
    `#[cfg(test)] mod tests { ... }` or `#[cfg(all(test, unix))] fn helper()`.
    Attributes on anything other than an item (match arms, fields) are
    ignored. Comments are already removed; literals do not count."""
    st = source.strip(code, "rust")
    ranges = []
    for m in RUST_CFG_TEST.finditer(code):
        if not _requires_test(m.group(1)):
            continue
        item = RUST_ITEM.match(code, m.end())
        if not item:
            continue
        depth_round = depth_curly = 0
        end = None
        for pos in range(item.end(), len(code)):
            ch = code[pos]
            if ch not in "()[]{};" or st.in_string(pos):
                continue
            if ch in "([":
                depth_round += 1
            elif ch in ")]":
                depth_round -= 1
            elif ch == ";" and depth_round == 0 and depth_curly == 0:
                end = pos
                break
            elif ch == "{" and depth_round == 0:
                depth_curly += 1
            elif ch == "}" and depth_round == 0:
                depth_curly -= 1
                if depth_curly == 0:
                    end = pos
                    break
        if end is not None:
            ranges.append((code.count("\n", 0, m.start()) + 1, code.count("\n", 0, end) + 1))
    return ranges


def run_code_rules(rel: str, text: str, lang: str, stripped: Optional[source.Stripped] = None) -> List[Finding]:
    out: List[Finding] = []
    lines = _Lines(text)
    imports = rules.go_imports(text) if lang == "go" else {}
    for rule in rules.rules_for(lang):
        if rule.requires and not rule.requires.search(text):
            continue
        pattern = rule.pattern
        if rule.go_pkg:
            alias = imports.get(rule.go_pkg)
            if not alias or alias == ".":
                continue
            key = (rule.id, alias)
            if key not in _GO_PATTERN_CACHE:
                _GO_PATTERN_CACHE[key] = re.compile(rule.pattern.pattern.replace("{pkg}", re.escape(alias)), rule.pattern.flags)
            pattern = _GO_PATTERN_CACHE[key]
        matches = []
        use_matches = []
        for m in pattern.finditer(text):
            if stripped is not None and not rule.in_strings and stripped.in_string(m.start()):
                continue  # text inside a string literal, not a call
            if lang == "rust" and RUST_USE.match(text, lines.starts[lines.line(m.start()) - 1]):
                use_matches.append(m)  # an import line; reported only if no use site matches
                continue
            matches.append(m)
        if not matches and use_matches:
            matches = use_matches[:1]
        for m in matches:
            over: Dict[str, str] = {}
            if rule.classify:
                res = rule.classify(m)
                if res is None:
                    continue
                over = res
            out.append(Finding(
                rule_id=rule.id,
                tier=over.get("tier", rule.tier),
                category=over.get("category", rule.category),
                algorithm=over.get("algorithm", rule.algorithm),
                title=over.get("title", rule.title),
                reason=over.get("reason", rule.reason),
                fix=over.get("fix", rule.fix),
                ref=rule.ref,
                path=rel,
                line=lines.line(m.start()),
            ))
    return out


def scan_file(rel: str, text: str, kind: Tuple[str, str], go_main_dirs: Set[str]) -> FileResult:
    res = FileResult()
    k, detail = kind
    comments: Dict[int, List[str]] = {}
    stripped_text = text
    if k == "code":
        st = source.strip(text, detail)
        stripped_text, comments = st.text, st.comments
        res.findings.extend(run_code_rules(rel, st.text, detail, st))
        if detail == "go":
            versions.check_go_directives(rel, text, res)
            if re.search(r"(?m)^package\s+main\b", st.text):
                go_main_dirs.add(os.path.dirname(rel))
    elif k == "config":
        server = detail
        if server == "sniff":
            server = configs.sniff_conf(text) or ""
            if not server:
                return res
        st = source.strip(text, server if server in source.SPECS else "hash")
        stripped_text, comments = st.text, st.comments
        configs.CHECKS[server](rel, st.text, res)
    elif k == "dockerfile":
        st = source.strip(text, "dockerfile")
        stripped_text, comments = st.text, st.comments
        versions.check_dockerfile(rel, st.text, res)
    elif k == "settings":
        st = source.strip(text, "hash")
        stripped_text, comments = st.text, st.comments
        versions.check_settings(rel, st.text, res)
    elif k == "gomod":
        st = source.strip(text, "go")
        stripped_text, comments = st.text, st.comments
        versions.check_gomod(rel, st.text, res)
    elif k == "nodever":
        versions.check_node_version_file(rel, text, res)
    elif k == "toolversions":
        st = source.strip(text, "hash")
        stripped_text, comments = st.text, st.comments
        versions.check_tool_versions(rel, st.text, res)
    elif k == "packagejson":
        versions.check_package_json(rel, text, res)
    elif k == "cargolock":
        versions.check_cargo_lock(rel, text, res)
    elif k == "pydeps":
        if rel.endswith((".txt", ".in")):
            st = source.strip(text, "hash")
            stripped_text, comments = st.text, st.comments
        versions.check_python_deps(rel, stripped_text, res)
    elif k == "gemlock":
        versions.check_gemfile_lock(rel, text, res)
    elif k == "composer":
        versions.check_composer(rel, text, res)
    elif k == "jvmbuild":
        st = source.strip(text, "xml" if rel.endswith(".xml") else "java")
        stripped_text, comments = st.text, st.comments
        versions.check_jvm_build(rel, st.text, res)
    elif k == "dotnetproj":
        st = source.strip(text, "xml")
        stripped_text, comments = st.text, st.comments
        versions.check_dotnet_project(rel, st.text, res)

    raw_lines = text.split("\n")
    code_lines = stripped_text.split("\n")
    _postprocess(rel, res, raw_lines, code_lines, comments)
    return res


# --------------------------------------------------------------- post-processing
# Snippets hide every quoted literal (optional b/r/u/f prefix, triple quotes,
# escapes, a value left open at the end of the line), except short ones made
# only of algorithm, cipher suite and protocol names, such as "RS256" or
# "ECDHE-RSA-AES128-GCM-SHA256", which are what a finding is about.
_Q = re.compile(r"[bBrRuUfF]{0,2}(?:\"\"\".*?(?:\"\"\"|$)|'''.*?(?:'''|$)"
                r"|\"(?:\\.|[^\"\\])*(?:\"|$)|'(?:\\.|[^'\\])*(?:'|$)|`(?:\\.|[^`\\])*(?:`|$))")
# One token is a run of these words and numbers, such as SHA256withRSA,
# X25519MLKEM768 or PKCS1Padding.
_CRYPTO_TOKEN = re.compile(
    r"(?i)^(?:rsa|dsa|ec|ecdsa|ecdhe|ecdh|dhe|dh|edh|eddsa|ed25519|ed448|x25519|x448|secp|prime|curve|brainpool|"
    r"aes|des|ede|rc4|chacha|poly|gcm|cbc|ecb|ctr|ccm|cfb|ofb|sha|md5|hmac|hkdf|pbkdf|scrypt|argon|bcrypt|"
    r"oaep|pss|pkcs|mgf|padding|no|tls|tlsv|ssl|sslv|dtls|hs|rs|es|ps|none|mlkem|kyber|mldsa|slhdsa|ml|kem|kex|slh|"
    r"dsa|null|aead|with|and|alg|enc|elb|security|policy|cipher|ciphers|groups|curves|named|"
    r"encrypt|decrypt|sign|verify|derive|bits|wrap|unwrap|key|[a-z]?\d+|[rkv]\d+)+$")
_CRYPTO_SINGLE = {"p", "r", "k", "v", "x"}
_PREFIX = "bBrRuUfF"


def _keep_literal(lit: str) -> bool:
    body = lit.lstrip(_PREFIX).strip("\"'`")
    if not body or len(body) > 48:
        return not body
    tokens = [t for t in re.split(r"[-_:.+/ =,]+", body) if t]
    # A lone number-like token such as "839201" or "a1b2c3d4" is hidden: it is
    # more likely a PIN than an algorithm name ("X25519" is the exception).
    if len(tokens) == 1 and re.fullmatch(r"(?:[a-z]?\d+)+", body, re.I) and body.lower() not in ("x25519", "x448"):
        return False
    return bool(tokens) and all(t.lower() in _CRYPTO_SINGLE or _CRYPTO_TOKEN.match(t) for t in tokens)


def _redact_literals(s: str) -> str:
    out, i = [], 0
    for m in _Q.finditer(s):
        lit = m.group(0)
        if not lit.lstrip(_PREFIX)[:1] in "\"'`":
            continue  # matched only prefix letters
        start = m.start()
        if start and (s[start - 1].isalnum() or s[start - 1] == "_") and lit[0] in _PREFIX:
            start += len(lit) - len(lit.lstrip(_PREFIX))  # an identifier, not a string prefix
        if _keep_literal(lit):
            continue
        q = lit.lstrip(_PREFIX)[0]
        out.append(s[i:start] + q + "<redacted>" + q)
        i = m.end()
    out.append(s[i:])
    return "".join(out)


# Secret shapes hidden in every value a report prints (details, versions,
# could-not-check items, suppression reasons) and in snippets.
_NAME = r"(?:password|passwd|pwd|passphrase|secret|token|credential|api[_-]?key|private[_-]?key)\w*"
_OP = r"[\\\"'\]]*\s*(?:=>|\|\|=|\?\?=|[!:=+]?==?|(?<!:):(?!:))\s*"
# A secret name anywhere in a word (DB_PASSWORD, client_secret, dbPassword).
# Its value is hidden to the end of the text.
_NAME_VALUE = (re.compile(r"(?i)(" + _NAME + _OP + r")\S.*"), r"\1<redacted>")
SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY[A-Z ]*-----.*"), "<private key material redacted>"),
    # Everything between scheme:// and the last @ of the same word (user,
    # password, or a token used as the user name)
    (re.compile(r"(?i)([a-z][a-z0-9+._-]*://)\S*@"), r"\1<redacted>@"),
    # DSNs without a scheme: user:password@tcp(...) or @unix(...)
    (re.compile(r"(?i)([\w.-]*:)\S*@(?=(?:tcp|unix)\()"), r"\1<redacted>@"),
    _NAME_VALUE,
    # Everything after an Authorization header name
    (re.compile(r"(?i)(authorization[\\\"'\]]*\s*(?:=>|[:=]|\s)\s*)\S.*"), r"\1<redacted>"),
    # Best effort: other Authorization credentials and well-known token shapes
    (re.compile(r"\b([Bb]earer|[Bb]asic|BEARER|BASIC)\s+(?=\S*(?:[0-9+/=]|[a-z][A-Z]|[A-Z][a-z]))[A-Za-z0-9._~+/=-]{8,}"),
     r"\1 <redacted>"),
    (re.compile(r"(?:(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z]))"
                r"|\b(?:gh[pousr]_|github_pat_|gl(?:pat|rt|dt|ptt|oas)-|xox[a-z]-|xapp-|[sr]k_(?:live|test)_|whsec_)[A-Za-z0-9_-]{8,}"
                r"|\bsk-[A-Za-z0-9_-]{20,}|hooks\.slack\.com/services/\S+"), "<redacted>"),
]
# In a source line, a function call after the name (token = jwt.encode(...))
# is code, not a secret, so it stays readable; quoted values are already hidden.
_CODE_VALUE = (re.compile(r"(?i)(" + _NAME + _OP + r")(?![\w.$]+\s*\()\S.*"), r"\1<redacted>")
REDACT = [_CODE_VALUE if p is _NAME_VALUE else p for p in SECRET_PATTERNS] + [
    (re.compile(r"[A-Za-z0-9+/=_-]{40,}"), "<long value redacted>"),
]


def redact_value(text: str) -> str:
    """Hide secret shapes in a value the scanner read, keeping the rest."""
    for rx, rep in SECRET_PATTERNS:
        text = rx.sub(rep, text)
    return text


def snippet(line: str) -> str:
    s = _redact_literals(line.strip())
    for rx, rep in REDACT:
        s = rx.sub(rep, s)
    return s if len(s) <= 160 else s[:157] + "..."


def _suppressions(comments: Dict[int, List[str]], code_lines: List[str], rel: str, res: FileResult) -> Dict[int, List[Tuple[Set[str], str]]]:
    by_line: Dict[int, List[Tuple[Set[str], str]]] = {}
    for line, texts in comments.items():
        for t in texts:
            m = SUPPRESS_RE.search(t)
            if not m:
                if SUPPRESS_LOOSE.search(t):
                    res.unchecked.append(Unchecked(rel, line, "suppression comment",
                                                   "Not applied: name the rule in brackets, for example "
                                                   "'pq-ready: ignore[py.rsa-keygen] reason'."))
                continue
            ids = {x.strip() for x in m.group(1).split(",") if x.strip()}
            # The reason ends at a closing block comment or a second comment on the same line.
            reason = re.split(r"\*/|-->|\s#\s|\s//\s", " " + m.group(2) + " ")[0].strip()
            targets = [line]
            if line - 1 < len(code_lines) and not code_lines[line - 1].strip():
                targets.append(line + 1)  # a comment on its own line covers the next line
            for tl in targets:
                by_line.setdefault(tl, []).append((ids, reason))
    return by_line


def _postprocess(rel: str, res: FileResult, raw_lines: List[str], code_lines: List[str],
                 comments: Dict[int, List[str]]) -> None:
    # File-level supersede: a key generation finding adds nothing when the same
    # file already shows how that key family is used.
    used = {rules.family(f.algorithm) for f in res.findings if f.category in ("key-transport", "key-agreement", "signature")}
    res.findings = [f for f in res.findings if not (f.category == "key-generation" and rules.family(f.algorithm) in used)]
    # Same rule, same line: report once.
    seen: Set[Tuple[str, int]] = set()
    unique = []
    for f in sorted(res.findings, key=lambda x: (x.line, TIER_RANK[x.tier], x.rule_id)):
        key = (f.rule_id, f.line)
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)
    res.findings = unique

    sup = _suppressions(comments, code_lines, rel, res) if comments else {}
    test = is_test_path(rel)
    test_ranges = rust_test_ranges("\n".join(code_lines)) if rel.endswith(".rs") and not test else []
    for f in res.findings:
        test = is_test_path(rel) or any(a <= f.line <= b for a, b in test_ranges)
        if 0 < f.line <= len(raw_lines):
            f.snippet = snippet(raw_lines[f.line - 1])
        for ids, reason in sup.get(f.line, []):
            if f.rule_id in ids or "*" in ids:
                f.suppressed = reason or "(no reason given)"
                break
        if test and f.tier in ("high", "medium"):
            f.context = "test"
            f.tier = "low"
            f.reason = f.reason + " Found in test code, so the tier is capped at low."
        elif test:
            f.context = "test"


def _fingerprints(findings: List[Finding]) -> None:
    counter: Dict[Tuple[str, str, str], int] = {}
    for f in sorted(findings, key=lambda x: (x.path, x.line, x.rule_id)):
        norm = " ".join(f.snippet.split())
        key = (f.rule_id, f.path, norm)
        n = counter.get(key, 0)
        counter[key] = n + 1
        f.fingerprint = hashlib.sha256(("%s|%s|%s|%d" % (f.rule_id, f.path, norm, n)).encode()).hexdigest()[:20]


# --------------------------------------------------------------- baseline
def load_baseline(path: str) -> Set[str]:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    items = data.get("findings", []) if isinstance(data, dict) else []
    return {str(i["fingerprint"]) for i in items if isinstance(i, dict) and i.get("fingerprint")}


def baseline_document(report: Report) -> Dict[str, object]:
    return {
        "tool": "pq-ready",
        "format": 1,
        "note": "Accepted findings. CI fails only on findings whose fingerprint is not listed here.",
        "findings": [
            {"fingerprint": f.fingerprint, "rule_id": f.rule_id, "path": f.path, "line": f.line}
            for f in report.findings if f.tier != "info"
        ],
    }


# --------------------------------------------------------------- main entry
def scan(root: str, opts: Optional[Options] = None, baseline: Optional[Set[str]] = None) -> Report:
    opts = opts or Options()
    report = Report(root=root)
    report.real_root = os.path.realpath(root)
    go_main_dirs: Set[str] = set()
    gomods: List[Tuple[str, Finding]] = []
    cargo_manifests: Dict[str, str] = {}  # Cargo.toml path -> text
    cargo_results: List[Tuple[str, FileResult]] = []
    for full, rel, kind in walk(root, opts, report):
        text = _read(full, rel, kind[0], opts, report)
        if text is None:
            continue
        report.files_scanned += 1
        if kind[0] == "cargotoml":
            cargo_manifests[rel] = text
            continue
        res = scan_file(rel, text, kind, go_main_dirs)
        report.findings.extend(res.findings)
        report.facts.extend(res.facts)
        report.unchecked.extend(res.unchecked)
        if kind[0] == "gomod":
            gomods.extend((rel, f) for f in res.findings if f.rule_id == "go.version-old")
        if kind[0] == "cargolock":
            cargo_results.append((rel, res))
    _resolve_cargo(report, cargo_manifests, cargo_results)
    # A go line only decides TLS defaults for programs (package main). For a
    # library module the importing program's go.mod decides.
    for rel, f in gomods:
        mod_dir = os.path.dirname(rel)
        if f.context == "test":
            continue  # already capped at low
        if not any(d == mod_dir or d.startswith(mod_dir + "/") or mod_dir == "" for d in go_main_dirs):
            f.tier = "medium"
            f.reason += (" No package main was found in this module, so this is a library: the go.mod of "
                         "each program that imports it decides.")
    _fingerprints(report.findings)
    for f in report.findings:
        if not opts.snippets:
            # No source lines by default: snippet redaction is a pattern match
            # and can miss a secret. Fingerprints are already computed.
            f.snippet = ""
        f.detail = redact_value(f.detail)
        if f.suppressed:
            f.suppressed = redact_value(f.suppressed)
    for x in report.facts:
        x.name, x.version, x.note = redact_value(x.name), redact_value(x.version), redact_value(x.note)
    for u in report.unchecked:
        u.what = redact_value(u.what)
    if baseline is not None:
        report.baseline_used = True
        current = {f.fingerprint for f in report.findings}
        for f in report.findings:
            f.baseline_state = "unchanged" if f.fingerprint in baseline else "new"
        report.baseline_absent = len(baseline - current)
    report.findings.sort(key=lambda f: (TIER_RANK[f.tier], f.path, f.line, f.rule_id))
    return report


def _resolve_cargo(report: Report, manifests: Dict[str, str], results: List[Tuple[str, FileResult]]) -> None:
    """A rustls entry in Cargo.lock only matters when the project uses rustls
    at runtime. Lockfiles also list test-only and optional dependencies, so a
    lockfile finding stays a finding only when a Cargo.toml in the same
    workspace names rustls as a normal dependency; otherwise it becomes a
    visible "could not check" item."""
    for lock_rel, res in results:
        lock_dir = os.path.dirname(lock_rel)
        prefix = lock_dir + "/" if lock_dir else ""
        members = [m for m in manifests if m.startswith(prefix)]
        direct = versions.cargo_workspace_uses_rustls([manifests[m] for m in members])
        for f in [x for x in res.findings if x.rule_id in ("rust.rustls-old", "rust.rustls-ring-only")]:
            if direct:
                continue
            report.findings.remove(f)
            for fact in res.facts:  # the version is known, its runtime use is not
                if fact.name == "rustls" and fact.line == f.line:
                    fact.hybrid_tls = "unknown"
            why = ("no Cargo.toml in this workspace names rustls (or a rustls feature) as a normal dependency"
                   if members else "no Cargo.toml was found next to this lockfile")
            report.unchecked.append(Unchecked(
                f.path, f.line, "%s (%s)" % (f.title, f.detail),
                "Lockfiles also list optional and test-only dependencies, and %s. "
                "Check whether your TLS goes through rustls: cargo tree -i rustls -e normal" % why))


def failing(report: Report, fail_on: str) -> List[Finding]:
    if fail_on == "never":
        return []
    limit = TIER_RANK[fail_on]
    return [f for f in report.findings
            if TIER_RANK[f.tier] <= limit and f.tier != "info" and not f.suppressed and f.baseline_state == "new"]
