"""Offline tests for the TLS and SSH helpers. Servers run on 127.0.0.1 only."""

import os
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest

import _paths  # noqa: F401
from pqready import probe


def _server_hello(version=0x0304, group=0x11EC, hrr=False, share_len=1120, suite=0x1301):
    rnd = probe.HRR_RANDOM if hrr else os.urandom(32)
    exts = b""
    if version == 0x0304:
        exts += struct.pack(">HHH", 0x002B, 2, 0x0304)
        if hrr:
            exts += struct.pack(">HHH", 0x0033, 2, group)
        else:
            exts += struct.pack(">HHHH", 0x0033, 4 + share_len, group, share_len) + b"\x00" * share_len
    body = struct.pack(">H", 0x0303) + rnd + b"\x20" + os.urandom(32) + struct.pack(">H", suite) + b"\x00"
    body += struct.pack(">H", len(exts)) + exts
    hs = b"\x02" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x03" + struct.pack(">H", len(hs)) + hs


class _OneShotServer:
    """Accepts connections on 127.0.0.1 and answers each with handler(conn)."""

    def __init__(self, handler, count=4):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.handler = handler
        self.count = count
        self.received = []
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        for _ in range(self.count):
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                try:
                    self.handler(conn, self)
                except OSError:
                    pass

    def close(self):
        self.sock.close()


def _read_client_hello(conn):
    data = b""
    while len(data) < 5:
        data += conn.recv(4096)
    need = 5 + struct.unpack(">H", data[3:5])[0]
    while len(data) < need:
        data += conn.recv(4096)
    return data


def _parse_client_hello(data):
    hs = data[5:]
    body = hs[4:]
    p = 2 + 32
    p += 1 + body[p]
    n = struct.unpack(">H", body[p:p + 2])[0]
    p += 2 + n
    p += 1 + body[p]
    total = struct.unpack(">H", body[p:p + 2])[0]
    p += 2
    exts = {}
    end = p + total
    while p < end:
        t, l = struct.unpack(">HH", body[p:p + 4])
        exts[t] = body[p + 4:p + 4 + l]
        p += 4 + l
    return exts


class ClientHelloTest(unittest.TestCase):
    def test_key_shares_have_rfc_sizes(self):
        ch = probe.client_hello("example.test", [0x11EC, 0x001D], [0x11EC, 0x001D], [0x0304, 0x0303])
        exts = _parse_client_hello(ch)
        ks = exts[0x0033]
        p, shares = 2, {}
        while p < len(ks):
            g, l = struct.unpack(">HH", ks[p:p + 4])
            shares[g] = ks[p + 4:p + 4 + l]
            p += 4 + l
        self.assertEqual(len(shares[0x11EC]), 1216)  # 1184 ML-KEM + 32 X25519
        self.assertEqual(len(shares[0x001D]), 32)
        self.assertIn(b"example.test", exts[0x0000])
        self.assertEqual(exts[0x002B][1:], b"\x03\x04\x03\x03")

    def test_encapsulation_key_passes_fips203_modulus_check(self):
        ek = probe.mlkem768_encapsulation_key()
        self.assertEqual(len(ek), 1184)
        coeffs = []
        for i in range(0, 1152, 3):
            b0, b1, b2 = ek[i], ek[i + 1], ek[i + 2]
            coeffs += [b0 | ((b1 & 0x0F) << 8), (b1 >> 4) | (b2 << 4)]
        self.assertTrue(all(c < 3329 for c in coeffs))

    def test_no_sni_for_ip_literals(self):
        self.assertTrue(probe._is_ip("127.0.0.1"))
        self.assertTrue(probe._is_ip("::1"))
        self.assertFalse(probe._is_ip("example.test"))


class ServerHelloTest(unittest.TestCase):
    def parse(self, data):
        r = probe.TlsResult("t", "t")
        self.assertTrue(probe.parse_server_reply(data, r))
        return r

    def test_hybrid_selected(self):
        r = self.parse(_server_hello())
        self.assertEqual((r.status, r.group, r.version), ("selected", "X25519MLKEM768", "TLS 1.3"))

    def test_hello_retry_request(self):
        r = self.parse(_server_hello(hrr=True, group=0x11EC))
        self.assertEqual((r.status, r.group), ("retry", "X25519MLKEM768"))

    def test_tls12(self):
        r = self.parse(_server_hello(version=0x0303, suite=0xC02F))
        self.assertEqual(r.status, "tls12")

    def test_alert(self):
        r = self.parse(b"\x15\x03\x03\x00\x02\x02\x28")
        self.assertEqual((r.status, r.alert), ("alert", "handshake_failure"))

    def test_not_tls(self):
        r = self.parse(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        self.assertEqual(r.status, "error")

    def test_partial_record_waits(self):
        data = _server_hello()
        r = probe.TlsResult("t", "t")
        self.assertFalse(probe.parse_server_reply(data[:100], r))
        self.assertTrue(probe.parse_server_reply(data, r))


class JudgeTest(unittest.TestCase):
    def mk(self, name, status, group=None, alert=None, error=None):
        r = probe.TlsResult(name, name, status=status, alert=alert, error=error)
        if group:
            r.group_id = group
            r.group = probe.GROUP_NAMES[group]
        return r

    def test_supported_not_chosen(self):
        code, v, _ = probe.judge([self.mk("browser", "selected", 0x001D), self.mk("hybrid-only", "selected", 0x11EC),
                                  self.mk("classical", "selected", 0x001D)])
        self.assertEqual(code, "not-chosen")
        self.assertIn("x25519", v)

    def test_browser_error_does_not_claim_a_choice(self):
        code, v, _ = probe.judge([self.mk("browser", "error", error="timeout"), self.mk("hybrid-only", "selected", 0x11EC),
                                  self.mk("classical", "selected", 0x001D)])
        self.assertEqual(code, "unknown")
        self.assertNotIn("None", v)
        self.assertIn("timeout", v)

    def test_hybrid_refused_classical_served_is_no_hybrid(self):
        code, v, _ = probe.judge([self.mk("browser", "alert", alert="handshake_failure"),
                                  self.mk("hybrid-only", "alert", alert="handshake_failure"),
                                  self.mk("classical", "selected", 0x001D)])
        self.assertEqual(code, "none")

    def test_classical_failure_is_reported(self):
        code, v, notes = probe.judge([self.mk("browser", "selected", 0x11EC), self.mk("classical", "alert", alert="handshake_failure")])
        self.assertEqual(code, "in-use")
        self.assertTrue(any("FAILED" in n for n in notes))

    def test_all_errors_is_could_not_check(self):
        code, v, _ = probe.judge([self.mk("browser", "error", error="timeout")])
        self.assertEqual((code, v), ("unknown", "could not check"))


class FakeServerTest(unittest.TestCase):
    def test_tls_end_to_end_against_fake_server(self):
        def handler(conn, srv):
            data = _read_client_hello(conn)
            exts = _parse_client_hello(data)
            groups = exts[0x000A][2:]
            offered = [struct.unpack(">H", groups[i:i + 2])[0] for i in range(0, len(groups), 2)]
            srv.received.append(offered)
            if 0x11EC in offered:
                conn.sendall(_server_hello(group=0x11EC))
            else:
                conn.sendall(_server_hello(group=0x001D, share_len=32))

        srv = _OneShotServer(handler)
        try:
            [v] = probe.check_tls("127.0.0.1", srv.port, timeout=5)
        finally:
            srv.close()
        self.assertTrue(v.verdict.startswith("hybrid in use"), v.verdict)
        self.assertEqual(len(srv.received), 4)

    def test_smtp_starttls(self):
        def handler(conn, srv):
            conn.sendall(b"220-mail.test ESMTP\r\n220 ready\r\n")
            assert conn.recv(1024).startswith(b"EHLO")
            conn.sendall(b"250-mail.test\r\n250-STARTTLS\r\n250 SIZE 1000\r\n")
            assert conn.recv(1024).startswith(b"STARTTLS")
            conn.sendall(b"220 go ahead\r\n")
            _read_client_hello(conn)
            conn.sendall(_server_hello(group=0x11EC))

        srv = _OneShotServer(handler)
        try:
            [v] = probe.check_tls("127.0.0.1", srv.port, timeout=5, starttls_proto="smtp")
        finally:
            srv.close()
        self.assertTrue(v.verdict.startswith("hybrid in use"), (v.verdict, [r.error for r in v.results]))

    def test_ssh_kexinit(self):
        def namelist(s):
            b = s.encode()
            return struct.pack(">I", len(b)) + b

        payload = b"\x14" + os.urandom(16) + namelist("mlkem768x25519-sha256,curve25519-sha256") + \
            namelist("ssh-ed25519,rsa-sha2-512") + b"".join(namelist("x") for _ in range(8)) + b"\x00" + b"\x00" * 4
        pad = 8 - ((len(payload) + 5) % 8) + 8
        packet = struct.pack(">IB", len(payload) + pad + 1, pad) + payload + b"\x00" * pad

        def handler(conn, srv):
            conn.sendall(b"SSH-2.0-OpenSSH_10.0\r\n")
            conn.recv(256)
            conn.sendall(packet)

        srv = _OneShotServer(handler, count=1)
        try:
            r = probe.check_ssh("127.0.0.1", srv.port, timeout=5)
        finally:
            srv.close()
        self.assertIsNone(r.error)
        self.assertEqual(r.pq_kex, ["mlkem768x25519-sha256"])
        self.assertEqual(r.host_keys, ["ssh-ed25519", "rsa-sha2-512"])


@unittest.skipUnless(shutil.which("openssl"), "openssl binary not available")
class RealOpenSSLTest(unittest.TestCase):
    """Runs only when the local openssl can serve X25519MLKEM768 (OpenSSL 3.5+)."""

    def test_against_local_s_server(self):
        exe = shutil.which("openssl")
        out = subprocess.run([exe, "version"], capture_output=True, text=True).stdout
        parts = out.split()
        try:
            major, minor = (int(x) for x in parts[1].split(".")[:2])
        except (IndexError, ValueError):
            self.skipTest("unknown openssl version: %s" % out)
        if parts[0] != "OpenSSL" or (major, minor) < (3, 5):
            self.skipTest("needs OpenSSL 3.5 or later, found %s" % out.strip())
        with tempfile.TemporaryDirectory() as d:
            key, cert = os.path.join(d, "k.pem"), os.path.join(d, "c.pem")
            subprocess.run([exe, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-keyout", key,
                            "-out", cert, "-days", "1", "-nodes", "-subj", "/CN=localhost"], capture_output=True, check=True)
            s = socket.socket()
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
            s.close()
            proc = subprocess.Popen([exe, "s_server", "-accept", "127.0.0.1:%d" % port, "-cert", cert, "-key", key,
                                     "-www", "-quiet"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                for _ in range(50):
                    try:
                        socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                        break
                    except OSError:
                        time.sleep(0.1)
                [v] = probe.check_tls("127.0.0.1", port, timeout=5)
            finally:
                proc.terminate()
                proc.wait(5)
        self.assertTrue(v.verdict.startswith("hybrid in use"), (v.verdict, v.notes))
        by = {r.probe: r for r in v.results}
        self.assertEqual(by["hybrid-only"].group, "X25519MLKEM768")
        self.assertIn(by["classical"].status, ("selected", "retry"))


if __name__ == "__main__":
    unittest.main()
