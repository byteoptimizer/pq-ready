"""Server configuration checks: nginx, Apache httpd, Caddy, HAProxy, OpenSSH,
Postfix and Dovecot.

Each check reads the comment-stripped text and looks at one directive at a
time. Cipher strings are negation aware: "!RC4" and "-3DES" are exclusions,
not uses.
"""

import re
from typing import List, Optional, Set

from .model import FileResult, define, hit

PQ_GROUP = re.compile(r"mlkem", re.I)
SRV_REF = "references/tls-servers.md"
SSH_REF = "references/ssh-and-mail.md"

WHY_NO13 = ("TLS 1.3 is not enabled. Hybrid key exchange (X25519MLKEM768) exists only in TLS 1.3, "
            "so these connections can never use it.")
WHY_PIN = ("The group list is set explicitly and has no ML-KEM hybrid, so it overrides library "
           "defaults that may already offer X25519MLKEM768.")
UPSTREAM = " This setting is for connections to upstream servers, which are often inside your network."

define("tls.no-tls13", "high", "tls-config", "TLS 1.3 disabled", WHY_NO13,
       "Enable TLSv1.3 next to TLSv1.2.", SRV_REF)
define("tls.groups-pinned", "high", "tls-config", "Key exchange groups pinned to classical curves", WHY_PIN,
       "Remove the override to use library defaults, or put X25519MLKEM768 first and keep X25519 as a fallback.", SRV_REF)
define("tls.legacy-cipher", "low", "legacy-cipher", "Legacy cipher enabled in cipher string",
       "The cipher string enables RC4, DES, 3DES, NULL, export or MD5 based suites. Not a quantum issue, "
       "but clean it up while you change this file.",
       "Remove the legacy suites, or exclude them with '!'.", SRV_REF)
define("tls.static-rsa", "medium", "key-transport", "TLS 1.2 static RSA key exchange enabled",
       "Static RSA key exchange has no forward secrecy: every recorded session opens with the server's "
       "RSA key, classically or with a future quantum computer.",
       "Remove suites without ECDHE or DHE from the TLS 1.2 cipher list.", SRV_REF)
define("ssh.kex-classical", "high", "tls-config", "SSH key exchange limited to classical algorithms",
       "KexAlgorithms is set to a list without mlkem768x25519-sha256 or sntrup761x25519-sha512. Recorded "
       "SSH sessions are a harvest now, decrypt later target.",
       "Remove the override (OpenSSH 10.0 and later default to mlkem768x25519-sha256), or prepend it with '^'.", SSH_REF)
define("ssh.legacy-cipher", "low", "legacy-cipher", "Legacy SSH cipher enabled",
       "3DES, Blowfish, CAST128 or arcfour enabled for SSH. Not a quantum issue; clean it up.",
       "Remove the legacy ciphers from the Ciphers list.", SSH_REF)
define("mail.groups-pinned", "high", "tls-config", "Mail server TLS groups pinned to classical curves", WHY_PIN,
       "Leave the setting empty or at its default, or include X25519MLKEM768.", SSH_REF)

TLS_VERSIONS = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
LEGACY_PARTS = {"RC4", "3DES", "DES", "CBC3", "NULL", "ENULL", "EXP", "EXPORT", "MD5", "RC2", "IDEA", "SEED", "EXP1024"}
FS_PREFIXES = ("ECDHE", "DHE", "EDH", "ECDH", "DH", "PSK", "SRP", "TLS_AES", "TLS_CHACHA", "TLS13", "KECDHE", "KEDH",
               "AECDSA", "ECDSA", "!", "-", "+", "@")


def _line_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _unquote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        return s[1:-1]
    return s


def cipher_issues(cipher_string: str) -> (List[str], List[str]):
    """Return (legacy, static_rsa) tokens that the string enables."""
    legacy, static_rsa = [], []
    tokens = re.split(r"[:,\s]+", _unquote(cipher_string))
    excluded = {t[1:].upper() for t in tokens if t[:1] in ("!", "-")}
    for tok in tokens:
        if not tok or tok[0] in "!-":
            continue
        tok = tok.lstrip("+")
        up = tok.upper()
        if up in ("LOW", "EXP", "EXPORT"):
            legacy.append(tok)  # asks for weak suites by name
            continue
        if up in ("ALL", "MEDIUM", "COMPLEMENTOFALL"):
            # These keywords take in 3DES (and on some builds RC4 or SEED)
            # unless the string excludes them.
            if not excluded & {"3DES", "MEDIUM"}:
                legacy.append(tok)
                continue
        if up in ("ALL", "MEDIUM", "COMPLEMENTOFALL", "HIGH") and not excluded & {"ANULL", "ADH", "AECDH", "ALL"}:
            legacy.append(tok + " (includes anonymous aNULL suites)")
            continue
        # Static RSA suites are part of OpenSSL's DEFAULT, HIGH and ALL lists, so
        # keywords are not reported for that; only explicitly named suites are.
        if tok.startswith("@") or up in ("ALL", "MEDIUM", "COMPLEMENTOFALL", "HIGH", "DEFAULT", "COMPLEMENTOFDEFAULT",
                                          "SECURE128", "SECURE192", "PROFILE=SYSTEM"):
            continue
        parts = {p.upper() for p in re.split(r"[-_+]", tok) if p}
        if parts & LEGACY_PARTS or tok.upper() in ("ANULL",):
            legacy.append(tok)
            continue
        if up.startswith("TLS_RSA_WITH_") or up == "KRSA" or (
                re.match(r"^(AES|CAMELLIA|ARIA)\d*-", up) and not up.startswith(FS_PREFIXES)):
            # Full OpenSSL suite names without a key exchange prefix (AES128-GCM-SHA256)
            # use static RSA. Aliases such as AESGCM are left alone.
            static_rsa.append(tok)
    return legacy, static_rsa


def _cipher_findings(res: FileResult, path: str, line: int, value: str, upstream: bool) -> None:
    legacy, static_rsa = cipher_issues(value)
    if legacy:
        res.findings.append(hit("tls.legacy-cipher", path, line, algorithm=legacy[0], detail=", ".join(legacy[:6])))
    if static_rsa:
        res.findings.append(hit("tls.static-rsa", path, line, algorithm="RSA", detail=", ".join(static_rsa[:6]),
                                tier="low" if upstream else None,
                                reason=None if not upstream else
                                "Static RSA key exchange has no forward secrecy." + UPSTREAM))


def _groups_finding(res: FileResult, path: str, line: int, groups: str, upstream: bool,
                    rule: str = "tls.groups-pinned") -> None:
    if PQ_GROUP.search(groups):
        return
    res.findings.append(hit(rule, path, line, detail=_unquote(groups).strip(),
                            tier="medium" if upstream else None,
                            reason=(WHY_PIN + UPSTREAM) if upstream else None))


def _conf_cmd(res: FileResult, path: str, line: int, args: str, upstream: bool) -> None:
    """OpenSSL SSL_CONF commands, used by nginx ssl_conf_command and Apache SSLOpenSSLConfCmd."""
    parts = args.split(None, 1)
    if len(parts) != 2:
        return
    cmd, value = parts[0].lower(), _unquote(parts[1])
    if cmd in ("groups", "curves"):
        _groups_finding(res, path, line, value, upstream)
    elif cmd == "maxprotocol" and value.strip() in ("SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2"):
        res.findings.append(hit("tls.no-tls13", path, line, detail="MaxProtocol " + value.strip(),
                                tier="medium" if upstream else None,
                                reason=(WHY_NO13 + UPSTREAM) if upstream else None))


# ---------------------------------------------------------------- nginx
NGINX_DIRECTIVE = re.compile(
    r"(?<![\w.])(?P<name>(?:proxy_|grpc_|uwsgi_)?ssl_(?:protocols|ecdh_curve|ciphers|conf_command))\s+(?P<args>[^;{}]*);")


def check_nginx(path: str, text: str, res: FileResult) -> None:
    for m in NGINX_DIRECTIVE.finditer(text):
        name, args = m.group("name"), m.group("args").strip()
        line = _line_at(text, m.start("name"))
        upstream = not name.startswith("ssl_")
        base = name.split("ssl_", 1)[1]
        if base == "protocols":
            toks = [_unquote(t) for t in args.split()]
            if toks and "TLSv1.3" not in toks and not any(t.startswith("$") for t in toks):
                res.findings.append(hit("tls.no-tls13", path, line, detail=" ".join(toks),
                                        tier="medium" if upstream else None,
                                        reason=(WHY_NO13 + UPSTREAM) if upstream else None))
        elif base == "ecdh_curve":
            if _unquote(args).lower() != "auto" and not args.startswith("$"):
                _groups_finding(res, path, line, args, upstream)
        elif base == "conf_command":
            _conf_cmd(res, path, line, args, upstream)
        elif base == "ciphers":
            _cipher_findings(res, path, line, args, upstream)


# ---------------------------------------------------------------- Apache httpd
APACHE_LINE = re.compile(r"(?im)^[ \t]*(SSLProtocol|SSLProxyProtocol|SSLOpenSSLConfCmd|SSLCipherSuite|SSLProxyCipherSuite)[ \t]+(.+?)[ \t]*$")


def apache_protocols(value: str) -> Set[str]:
    enabled: Set[str] = set()
    for tok in value.split():
        sign = tok[0] if tok[0] in "+-" else "+"
        name = tok.lstrip("+-")
        names = TLS_VERSIONS[1:] if name.lower() == "all" else [n for n in TLS_VERSIONS if n.lower() == name.lower()]
        for n in names:
            if sign == "-":
                enabled.discard(n)
            else:
                enabled.add(n)
    return enabled


def check_apache(path: str, text: str, res: FileResult) -> None:
    for m in APACHE_LINE.finditer(text):
        name, value = m.group(1), m.group(2)
        line = _line_at(text, m.start(1))
        upstream = "Proxy" in name
        lname = name.lower()
        if lname in ("sslprotocol", "sslproxyprotocol"):
            if "TLSv1.3" not in apache_protocols(value):
                res.findings.append(hit("tls.no-tls13", path, line, detail=value, tier="medium" if upstream else None,
                                        reason=(WHY_NO13 + UPSTREAM) if upstream else None))
        elif lname == "sslopensslconfcmd":
            _conf_cmd(res, path, line, value, False)
        else:
            parts = value.split()
            if len(parts) >= 2 and parts[0].upper() in ("TLSV1.3", "SSL"):
                continue  # the TLS 1.3 suite list; it has no legacy or static RSA suites
            _cipher_findings(res, path, line, value, upstream)


# ---------------------------------------------------------------- Caddy
CADDY_PROTOCOLS = re.compile(r"(?m)^[ \t]*protocols[ \t]+(tls1\.[0-3])(?:[ \t]+(tls1\.[0-3]))?[ \t]*$")
CADDY_CURVES = re.compile(r"(?m)^[ \t]*curves[ \t]+([^\n{}]+?)[ \t]*$")


def check_caddy(path: str, text: str, res: FileResult) -> None:
    for m in CADDY_PROTOCOLS.finditer(text):
        top = m.group(2)
        if top and top != "tls1.3":
            res.findings.append(hit("tls.no-tls13", path, _line_at(text, m.start()), detail=m.group(0).strip()))
    for m in CADDY_CURVES.finditer(text):
        _groups_finding(res, path, _line_at(text, m.start()), m.group(1), False)


# ---------------------------------------------------------------- HAProxy
HAPROXY_LINE = re.compile(r"(?m)^[ \t]*(\S+)(.*)$")
MAX_BELOW_13 = re.compile(r"(?i)\bssl-max-ver\s+(SSLv3|TLSv1\.0|TLSv1\.1|TLSv1\.2)\b|(?<![\w-])(no-tlsv13|force-tlsv12|force-tlsv11|force-tlsv10|force-sslv3)\b")


def check_haproxy(path: str, text: str, res: FileResult) -> None:
    for m in HAPROXY_LINE.finditer(text):
        kw, rest = m.group(1), m.group(2)
        line = _line_at(text, m.start(1))
        lkw = kw.lower()
        upstream = "server" in lkw  # server, default-server, ssl-default-server-*
        if lkw in ("ssl-default-bind-curves", "ssl-default-server-curves"):
            _groups_finding(res, path, line, rest.strip(), upstream)
            continue
        if lkw in ("ssl-default-bind-ciphers", "ssl-default-server-ciphers"):
            _cipher_findings(res, path, line, rest.strip(), upstream)
            continue
        if lkw in ("bind", "server", "default-server", "ssl-default-bind-options", "ssl-default-server-options"):
            mm = MAX_BELOW_13.search(rest)
            if mm:
                res.findings.append(hit("tls.no-tls13", path, line, detail=mm.group(0),
                                        tier="medium" if upstream else None,
                                        reason=(WHY_NO13 + UPSTREAM) if upstream else None))
            cm = re.search(r"(?<![\w-])curves\s+(\S+)", rest)
            if cm:
                _groups_finding(res, path, line, cm.group(1), upstream)
            ci = re.search(r"(?<![\w-])ciphers\s+(\S+)", rest)
            if ci:
                _cipher_findings(res, path, line, ci.group(1), upstream)


# ---------------------------------------------------------------- OpenSSH
SSH_PQ_KEX = {"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}
SSH_LEGACY_CIPHERS = {"3des-cbc", "blowfish-cbc", "cast128-cbc", "arcfour", "arcfour128", "arcfour256"}
SSH_LINE = re.compile(r"(?im)^[ \t]*(KexAlgorithms|Ciphers)(?:[ \t]*=[ \t]*|[ \t]+)(\S+)")


def check_ssh(path: str, text: str, res: FileResult) -> None:
    for m in SSH_LINE.finditer(text):
        key, value = m.group(1).lower(), m.group(2)
        line = _line_at(text, m.start(1))
        prefix = value[0] if value[0] in "+-^" else ""
        names = {n.strip().lower() for n in value.lstrip("+-^").split(",") if n.strip()}
        if key == "kexalgorithms":
            if prefix in ("+", "^"):
                continue  # adds to the default list, which keeps the PQ defaults
            if prefix == "-":
                removed = names & SSH_PQ_KEX
                if removed:
                    res.findings.append(hit("ssh.kex-classical", path, line, detail="removes " + ", ".join(sorted(removed)),
                                            reason="KexAlgorithms removes the post-quantum key exchange from the defaults. "
                                                   "Recorded SSH sessions are a harvest now, decrypt later target."))
                continue
            if not names & SSH_PQ_KEX:
                res.findings.append(hit("ssh.kex-classical", path, line, detail=value))
        else:
            if prefix == "-":
                continue
            legacy = sorted(names & SSH_LEGACY_CIPHERS)
            if legacy:
                res.findings.append(hit("ssh.legacy-cipher", path, line, algorithm=legacy[0], detail=", ".join(legacy)))


# ---------------------------------------------------------------- Postfix and Dovecot
POSTFIX_LINE = re.compile(r"(?m)^[ \t]*(tls_eecdh_auto_curves)[ \t]*=[ \t]*(.*(?:\n[ \t]+.*)*)")
DOVECOT_LINE = re.compile(r"(?m)^[ \t]*(ssl_curve_list)[ \t]*=[ \t]*(\S.*)$")


def check_mail(path: str, text: str, res: FileResult) -> None:
    for regex in (POSTFIX_LINE, DOVECOT_LINE):
        for m in regex.finditer(text):
            value = " ".join(m.group(2).split())
            if not value or value.startswith("$"):
                continue
            _groups_finding(res, path, _line_at(text, m.start(1)), value, False, rule="mail.groups-pinned")


# ---------------------------------------------------------------- sniffing
def sniff_conf(text: str) -> Optional[str]:
    """Decide which server a generic *.conf file belongs to."""
    if re.search(r"(?im)^[ \t]*(<VirtualHost\b|SSLEngine\b|SSLProtocol\b|SSLCipherSuite\b|LoadModule\b)", text):
        return "apache"
    if re.search(r"(?m)^[ \t]*(server|http|stream|upstream|location)\b[^\n;]*\{", text) or \
            re.search(r"(?m)^[ \t]*(?:proxy_|grpc_|uwsgi_)?ssl_(protocols|ecdh_curve|ciphers|certificate)\s", text):
        return "nginx"
    if re.search(r"(?m)^[ \t]*(frontend|backend|listen|defaults|global)\b", text) and re.search(r"(?m)^[ \t]*(bind|server|mode)\s", text):
        return "haproxy"
    if re.search(r"(?im)^[ \t]*(KexAlgorithms|HostKeyAlgorithms|PermitRootLogin|PasswordAuthentication)\b", text):
        return "ssh"
    if re.search(r"(?m)^[ \t]*ssl_curve_list[ \t]*=", text):
        return "mail"
    return None


CHECKS = {
    "nginx": check_nginx,
    "apache": check_apache,
    "caddy": check_caddy,
    "haproxy": check_haproxy,
    "ssh": check_ssh,
    "mail": check_mail,
}
