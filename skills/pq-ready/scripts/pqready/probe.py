"""Live checks against one host the user names: TLS 1.3 key exchange group
(optionally after STARTTLS) and the SSH key exchange offer.

The TLS check sends a hand-built ClientHello and reads only the server's
first reply (ServerHello, HelloRetryRequest or alert), then closes the
connection. It never completes a handshake, sends no application data and
does not log in anywhere. The SSH check reads the server's KEXINIT, which the
server sends before any authentication, then closes.

Wire formats: TLS 1.3 (RFC 8446), hybrid groups (RFC 10024), ML-KEM
encapsulation keys (FIPS 203), SSH transport (RFC 4253).
"""

import secrets
import socket
import struct
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Tuple

X25519MLKEM768 = 0x11EC
X25519 = 0x001D
GROUP_NAMES = {
    0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
    0x001D: "x25519", 0x001E: "x448", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x6399: "X25519Kyber768Draft00 (obsolete)",
}
PQ_GROUPS = {0x11EC, 0x11EB, 0x11ED, 0x0200, 0x0201, 0x0202}
CIPHER_NAMES = {0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256"}
TLS13_SUITES = [0x1301, 0x1302, 0x1303]
TLS12_SUITES = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC009, 0xC013, 0xC00A, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
SIG_ALGS = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807, 0x0808, 0x0203, 0x0201]
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
ALERTS = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure",
          42: "bad_certificate", 47: "illegal_parameter", 50: "decode_error", 51: "decrypt_error",
          70: "protocol_version", 71: "insufficient_security", 80: "internal_error", 86: "inappropriate_fallback",
          109: "missing_extension", 110: "unsupported_extension", 112: "unrecognized_name", 120: "no_application_protocol"}
VERSIONS = {0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1", 0x0301: "TLS 1.0"}

ONSCANNER_PQ_CHECK = "https://onscanner.com/tools/post-quantum-tls-check"


# --------------------------------------------------------------- ClientHello
def mlkem768_encapsulation_key() -> bytes:
    """A random but well-formed ML-KEM-768 encapsulation key (1184 bytes).

    Servers must run the FIPS 203 modulus check on it (every 12-bit
    coefficient below q = 3329), so random bytes would be rejected. We never
    need the matching decapsulation key: the probe stops at ServerHello.
    """
    q = 3329
    out = bytearray()
    for _ in range(3 * 256 // 2):
        a, b = secrets.randbelow(q), secrets.randbelow(q)
        out += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
    out += secrets.token_bytes(32)  # rho
    return bytes(out)


def key_share_for(group: int) -> bytes:
    if group == X25519MLKEM768:
        return mlkem768_encapsulation_key() + secrets.token_bytes(32)  # RFC 10024: ML-KEM part first
    if group == X25519:
        return secrets.token_bytes(32)
    raise ValueError("no key share builder for group 0x%04x" % group)


def _u16(n: int) -> bytes:
    return struct.pack(">H", n)


def _ext(ext_type: int, body: bytes) -> bytes:
    return _u16(ext_type) + _u16(len(body)) + body


def client_hello(sni: Optional[str], groups: List[int], shares: List[int], versions: List[int]) -> bytes:
    suites = TLS13_SUITES + (TLS12_SUITES if 0x0303 in versions else [])
    exts = b""
    if sni:
        name = sni.encode("idna")
        entry = b"\x00" + _u16(len(name)) + name
        exts += _ext(0x0000, _u16(len(entry)) + entry)
    exts += _ext(0x000A, _u16(2 * len(groups)) + b"".join(_u16(g) for g in groups))
    exts += _ext(0x000B, b"\x01\x00")
    exts += _ext(0x000D, _u16(2 * len(SIG_ALGS)) + b"".join(_u16(s) for s in SIG_ALGS))
    exts += _ext(0x0017, b"")
    exts += _ext(0x002B, bytes((2 * len(versions),)) + b"".join(_u16(v) for v in versions))
    exts += _ext(0x002D, b"\x01\x01")
    ks = b"".join(_u16(g) + _u16(len(k)) + k for g, k in ((g, key_share_for(g)) for g in shares))
    exts += _ext(0x0033, _u16(len(ks)) + ks)
    exts += _ext(0xFF01, b"\x00")
    body = (b"\x03\x03" + secrets.token_bytes(32) + b"\x20" + secrets.token_bytes(32)
            + _u16(2 * len(suites)) + b"".join(_u16(s) for s in suites) + b"\x01\x00"
            + _u16(len(exts)) + exts)
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + _u16(len(hs)) + hs


# --------------------------------------------------------------- ServerHello
@dataclass
class TlsResult:
    probe: str
    offered: str
    status: str = "error"  # selected, retry, tls12, alert, error
    version: Optional[str] = None
    group: Optional[str] = None
    group_id: Optional[int] = None
    cipher: Optional[str] = None
    alert: Optional[str] = None
    error: Optional[str] = None
    address: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def parse_server_reply(data: bytes, res: TlsResult) -> bool:
    """Fill res from the bytes received so far. Returns True when decided."""
    hs = b""
    i = 0
    while i + 5 <= len(data):
        ctype, _ver, length = data[i], data[i + 1:i + 3], struct.unpack(">H", data[i + 3:i + 5])[0]
        if i + 5 + length > len(data):
            break
        payload = data[i + 5:i + 5 + length]
        i += 5 + length
        if ctype == 21 and len(payload) >= 2:
            res.status = "alert"
            res.alert = ALERTS.get(payload[1], "alert %d" % payload[1])
            return True
        if ctype != 22:
            res.status, res.error = "error", "unexpected record type %d" % ctype
            return True
        hs += payload
        if len(hs) >= 4:
            if hs[0] != 2:
                res.status, res.error = "error", "first handshake message is type %d, not ServerHello" % hs[0]
                return True
            hlen = struct.unpack(">I", b"\x00" + hs[1:4])[0]
            if len(hs) >= 4 + hlen:
                _parse_server_hello(hs[4:4 + hlen], res)
                return True
    if data and data[0] not in (21, 22):
        res.status, res.error = "error", "the server did not answer with TLS (is this a TLS port?)"
        return True
    return False


def _parse_server_hello(b: bytes, res: TlsResult) -> None:
    try:
        legacy = struct.unpack(">H", b[0:2])[0]
        rnd = b[2:34]
        sid_len = b[34]
        p = 35 + sid_len
        suite = struct.unpack(">H", b[p:p + 2])[0]
        p += 3  # suite + compression
        version = legacy
        group = None
        if p + 2 <= len(b):
            ext_total = struct.unpack(">H", b[p:p + 2])[0]
            p += 2
            end = min(len(b), p + ext_total)
            while p + 4 <= end:
                et, el = struct.unpack(">HH", b[p:p + 4])
                body = b[p + 4:p + 4 + el]
                p += 4 + el
                if et == 0x002B and len(body) >= 2:
                    version = struct.unpack(">H", body[:2])[0]
                elif et == 0x0033 and len(body) >= 2:
                    group = struct.unpack(">H", body[:2])[0]
    except (IndexError, struct.error):
        res.status, res.error = "error", "could not parse the ServerHello"
        return
    res.version = VERSIONS.get(version, "0x%04x" % version)
    res.cipher = CIPHER_NAMES.get(suite, "0x%04x" % suite)
    if group is not None:
        res.group_id = group
        res.group = GROUP_NAMES.get(group, "0x%04x" % group)
    if rnd == HRR_RANDOM:
        res.status = "retry"
    elif version == 0x0304:
        res.status = "selected"
    else:
        res.status = "tls12"


# --------------------------------------------------------------- STARTTLS
def _read_lines(sock: socket.socket, done) -> List[str]:
    buf = b""
    lines: List[str] = []
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("connection closed during STARTTLS")
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            text = line.decode("latin-1").rstrip("\r")
            lines.append(text)
            if done(text):
                return lines
        if len(buf) > 65536 or len(lines) > 500:
            raise ConnectionError("STARTTLS reply too long")


def starttls(sock: socket.socket, proto: str) -> None:
    if proto == "smtp":
        _read_lines(sock, lambda l: l[:4] in ("220 ",) or (l[:3].isdigit() and l[3:4] == " "))
        sock.sendall(b"EHLO pq-ready.invalid\r\n")
        lines = _read_lines(sock, lambda l: l[:3].isdigit() and l[3:4] == " ")
        if not any("STARTTLS" in l.upper() for l in lines):
            raise ConnectionError("the SMTP server does not offer STARTTLS")
        sock.sendall(b"STARTTLS\r\n")
        reply = _read_lines(sock, lambda l: l[:3].isdigit() and l[3:4] == " ")
        if not reply[-1].startswith("220"):
            raise ConnectionError("STARTTLS refused: %s" % reply[-1][:80])
    elif proto == "imap":
        _read_lines(sock, lambda l: l.startswith("* "))
        sock.sendall(b"a1 STARTTLS\r\n")
        reply = _read_lines(sock, lambda l: l.startswith("a1 "))
        if not reply[-1].upper().startswith("A1 OK"):
            raise ConnectionError("STARTTLS refused: %s" % reply[-1][:80])
    elif proto == "pop3":
        _read_lines(sock, lambda l: l.startswith(("+OK", "-ERR")))
        sock.sendall(b"STLS\r\n")
        reply = _read_lines(sock, lambda l: l.startswith(("+OK", "-ERR")))
        if not reply[-1].startswith("+OK"):
            raise ConnectionError("STLS refused: %s" % reply[-1][:80])
    else:
        raise ValueError("unknown STARTTLS protocol %s" % proto)


# --------------------------------------------------------------- running probes
PROBES: List[Tuple[str, str, List[int], List[int], List[int]]] = [
    # name, description, supported_groups, key shares, versions
    ("browser", "hybrid and X25519 key shares, like current browsers",
     [X25519MLKEM768, X25519, 0x0017, 0x0018], [X25519MLKEM768, X25519], [0x0304, 0x0303]),
    ("hybrid-only", "only X25519MLKEM768, TLS 1.3 only",
     [X25519MLKEM768], [X25519MLKEM768], [0x0304]),
    ("classical", "classical groups only, like an older client",
     [X25519, 0x0017, 0x0018], [X25519], [0x0304, 0x0303]),
    ("preference", "hybrid listed first but only an X25519 key share",
     [X25519MLKEM768, X25519], [X25519], [0x0304]),
]


def run_probe(address: Tuple, family: int, sni: Optional[str], probe: Tuple, timeout: float,
              starttls_proto: Optional[str]) -> TlsResult:
    name, desc, groups, shares, versions = probe
    res = TlsResult(probe=name, offered=desc, address=address[0])
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(address)
            if starttls_proto:
                starttls(sock, starttls_proto)
            sock.sendall(client_hello(sni, groups, shares, versions))
            data = b""
            while True:
                chunk = sock.recv(16384)
                if not chunk:
                    if not parse_server_reply(data, res):
                        res.status, res.error = "error", "connection closed before ServerHello"
                    break
                data += chunk
                if parse_server_reply(data, res):
                    break
                if len(data) > 262144:
                    res.status, res.error = "error", "no ServerHello in the first 256 KB"
                    break
    except (OSError, ConnectionError, ValueError) as exc:
        res.status, res.error = "error", "%s: %s" % (exc.__class__.__name__, exc)
    return res


def resolve(host: str, port: int, all_ips: bool) -> List[Tuple[int, Tuple]]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    seen, out = set(), []
    for fam, _, _, _, addr in infos:
        if addr[0] in seen:
            continue
        seen.add(addr[0])
        out.append((fam, addr))
    return out if all_ips else out[:1]


@dataclass
class TlsVerdict:
    host: str
    port: int
    starttls: Optional[str]
    results: List[TlsResult] = field(default_factory=list)
    verdict: str = "could not check"
    code: str = "unknown"  # in-use, not-chosen, none, unknown
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        d = asdict(self)
        d["results"] = [r.to_dict() for r in self.results]
        return d


VERDICT_IN_USE, VERDICT_NOT_CHOSEN, VERDICT_NONE, VERDICT_UNKNOWN = "in-use", "not-chosen", "none", "unknown"


def judge(results: List[TlsResult]) -> Tuple[str, str, List[str]]:
    """Return (code, verdict text, notes). Codes: in-use, not-chosen, none, unknown."""
    by = {r.probe: r for r in results}
    notes: List[str] = []
    b, h, c, p = by.get("browser"), by.get("hybrid-only"), by.get("classical"), by.get("preference")
    if not results or all(r.status == "error" for r in results):
        err = results[0].error if results else "no probes"
        return VERDICT_UNKNOWN, "could not check", ["No probe got an answer: %s" % (err or "unknown error")]
    hybrid_ok = bool(h and h.status == "selected" and h.group_id in PQ_GROUPS)
    browser_answered = bool(b and b.status in ("selected", "retry"))
    classical_ok = bool(c and c.status in ("selected", "retry", "tls12"))
    if b and b.status == "tls12":
        code, verdict = VERDICT_NONE, "no hybrid: the server negotiated TLS 1.2, and hybrid key exchange needs TLS 1.3"
    elif b and b.status == "selected" and b.group_id in PQ_GROUPS:
        code, verdict = VERDICT_IN_USE, "hybrid in use: a browser-like client gets %s" % b.group
    elif hybrid_ok and browser_answered:
        code, verdict = VERDICT_NOT_CHOSEN, "hybrid supported but not chosen: a browser-like client gets %s" % b.group
    elif hybrid_ok:
        code, verdict = VERDICT_UNKNOWN, ("hybrid supported, but the browser-like probe got no usable answer (%s), "
                                          "so what real browsers get is unknown" % (b.alert or b.error if b else "not run"))
    elif browser_answered:
        code, verdict = VERDICT_NONE, "no hybrid: the server picks %s and refuses a hybrid-only client" % (b.group or "a classical group")
    elif classical_ok and h and h.status == "alert":
        code, verdict = VERDICT_NONE, ("no hybrid: the server refuses ClientHellos that offer the hybrid but serves classical "
                                       "clients (a large ClientHello problem in a middlebox can look the same)")
    else:
        code, verdict = VERDICT_UNKNOWN, "could not check"
    if h:
        if h.status == "selected":
            notes.append("Hybrid-only client: accepted (%s)." % h.group)
        elif h.status == "alert":
            notes.append("Hybrid-only client: refused with alert %s." % h.alert)
        elif h.status == "error":
            notes.append("Hybrid-only client: no answer (%s)." % h.error)
    if c:
        if classical_ok:
            notes.append("Classical client: still connects (%s%s)." % (
                "after HelloRetryRequest for " if c.status == "retry" else "", c.group or c.version))
        else:
            notes.append("Classical client: FAILED (%s). Older clients may break." % (c.alert or c.error))
    if p:
        if p.status == "retry" and p.group_id in PQ_GROUPS:
            notes.append("Preference: the server asks for the hybrid with a HelloRetryRequest even when the client sent only X25519.")
        elif p.status == "selected":
            notes.append("Preference: the server accepts X25519 without asking for the hybrid when the client sends only an X25519 share.")
    return code, verdict, notes


def check_tls(host: str, port: int, sni: Optional[str] = None, timeout: float = 8.0, all_ips: bool = False,
              starttls_proto: Optional[str] = None) -> List[TlsVerdict]:
    sni = sni if sni is not None else (None if _is_ip(host) else host)
    try:
        targets = resolve(host, port, all_ips)
    except OSError as exc:
        v = TlsVerdict(host, port, starttls_proto)
        v.notes.append("Could not resolve %s: %s" % (host, exc))
        return [v]
    out = []
    for fam, addr in targets:
        v = TlsVerdict(host, port, starttls_proto)
        v.results = [run_probe(addr, fam, sni, pr, timeout, starttls_proto) for pr in PROBES]
        v.code, v.verdict, v.notes = judge(v.results)
        out.append(v)
    return out


def _is_ip(host: str) -> bool:
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(fam, host)
            return True
        except OSError:
            continue
    return False


# --------------------------------------------------------------- SSH
SSH_PQ_KEX = ("mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com")


@dataclass
class SshResult:
    host: str
    port: int
    banner: str = ""
    kex: List[str] = field(default_factory=list)
    host_keys: List[str] = field(default_factory=list)
    pq_kex: List[str] = field(default_factory=list)
    verdict: str = "could not check"
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def parse_kexinit(payload: bytes) -> Tuple[List[str], List[str]]:
    if not payload or payload[0] != 20:
        raise ValueError("expected SSH_MSG_KEXINIT")
    p = 17  # message code + 16 byte cookie
    lists = []
    for _ in range(10):
        n = struct.unpack(">I", payload[p:p + 4])[0]
        lists.append(payload[p + 4:p + 4 + n].decode("ascii", "replace"))
        p += 4 + n
    return lists[0].split(","), lists[1].split(",")


def check_ssh(host: str, port: int = 22, timeout: float = 8.0) -> SshResult:
    res = SshResult(host, port)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            buf = b""
            while b"SSH-" not in buf or not buf[buf.index(b"SSH-"):].count(b"\n"):
                chunk = sock.recv(4096)
                if not chunk:
                    raise ConnectionError("closed before the SSH banner")
                buf += chunk
                if len(buf) > 16384:
                    raise ConnectionError("no SSH banner in the first 16 KB")
            start = buf.index(b"SSH-")
            end = buf.index(b"\n", start)
            res.banner = buf[start:end].decode("ascii", "replace").strip()
            rest = buf[end + 1:]
            sock.sendall(b"SSH-2.0-pq_ready_probe\r\n")
            while len(rest) < 5:
                chunk = sock.recv(4096)
                if not chunk:
                    raise ConnectionError("closed before KEXINIT")
                rest += chunk
            plen = struct.unpack(">I", rest[:4])[0]
            if plen > 65536:
                raise ValueError("implausible packet length")
            while len(rest) < 4 + plen:
                chunk = sock.recv(4096)
                if not chunk:
                    raise ConnectionError("closed during KEXINIT")
                rest += chunk
            pad = rest[4]
            payload = rest[5:4 + plen - pad]
            res.kex, res.host_keys = parse_kexinit(payload)
    except (OSError, ConnectionError, ValueError, struct.error) as exc:
        res.error = "%s: %s" % (exc.__class__.__name__, exc)
        return res
    res.pq_kex = [k for k in res.kex if k in SSH_PQ_KEX]
    res.verdict = ("post-quantum key exchange offered: " + ", ".join(res.pq_kex)) if res.pq_kex else \
        "no post-quantum key exchange offered"
    return res
