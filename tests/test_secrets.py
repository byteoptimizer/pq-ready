"""Secret files are not opened, secret values are redacted, reads are safe."""

import os
import shutil
import tempfile
import unittest

import _paths  # noqa: F401
from pqready import engine, output

SETTING = "GODEBUG: tlsmlkem=0\n"


class SecretFilesTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def write(self, name, text):
        path = os.path.join(self.dir, name)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def test_secret_config_files_are_not_opened(self):
        names = ["secrets.toml", ".secrets.toml", "credentials.yml", "credentials.yaml",
                 "vault.yml", "vault.yaml", "database.yml", "secrets.prod.yaml", "credentials.local.json",
                 "secret.properties"]
        for n in names:
            self.write(n, SETTING)
        rep = engine.scan(self.dir)
        self.assertEqual(sorted(rep.not_opened), sorted(names))
        self.assertEqual(rep.files_scanned, 0)
        self.assertEqual(rep.findings, [])

    def test_templates_and_ordinary_names_are_read(self):
        for n in ["sealed-secrets-controller.yaml", "external-secrets.yaml", "example-secrets.yaml",
                  "secrets-store-csi-driver.yaml", "secrets.yaml.example", "secrets.example.yaml", "credentials.sample.json",
                  "secrets.template.yml", "secrets.dist.toml", "config.yaml", "secret_rotation.py",
                  "keys.yaml", "vault-values.yaml", "vault.conf"]:
            self.assertFalse(engine._is_secret(n), n)
        self.write("secrets.yaml.example", SETTING)
        rep = engine.scan(self.dir)
        self.assertEqual(rep.not_opened, [])
        self.assertEqual(rep.files_scanned, 1)

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "needs O_NOFOLLOW")
    def test_read_refuses_a_symlink(self):
        # walk() skips symlinks; this is the case where a file is swapped for
        # one after walk() looked at it.
        target = self.write("real.yaml", SETTING)
        link = os.path.join(self.dir, "swapped.yaml")
        os.symlink(target, link)
        rep = engine.Report(root=self.dir)
        self.assertIsNone(engine._read(link, "swapped.yaml", "settings", engine.Options(), rep))
        self.assertIn("could not read", rep.skipped)

    def test_read_refuses_a_file_outside_the_tree(self):
        # A directory on the way swapped for a symlink after walk() looked at it.
        outside = tempfile.mkdtemp()
        try:
            with open(os.path.join(outside, "app.yaml"), "w") as fh:
                fh.write(SETTING)
            try:
                os.symlink(outside, os.path.join(self.dir, "sub"))
            except (OSError, NotImplementedError):
                self.skipTest("cannot create symlinks here (Windows without the privilege)")
            rep = engine.Report(root=self.dir)
            full = os.path.join(self.dir, "sub", "app.yaml")
            self.assertIsNone(engine._read(full, "sub/app.yaml", "settings", engine.Options(), rep))
            self.assertIn("moved outside the scanned tree", rep.skipped)
        finally:
            shutil.rmtree(outside)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs mkfifo")
    def test_fifo_does_not_hang(self):
        os.mkfifo(os.path.join(self.dir, "pipe.py"))
        rep = engine.scan(self.dir)
        self.assertEqual(rep.skipped.get("not a regular file"), ["pipe.py"])


class RedactionTest(unittest.TestCase):
    CASES = [
        ('token = jwt.encode(payload, "my secret", algorithm="HS256")', "my secret"),
        ("jwt.sign(p, 'abc', { algorithm: 'HS256' })", "abc"),
        ("password=abc", "abc"),
        ('password: "hunter two"', "hunter two"),
        ("if password == 'hunter2':", "hunter2"),
        ('DB = "postgres://admin:s3cr3t@db:5432/app"', "s3cr3t"),
        ('key = "abcdefg"', "abcdefg"),
        ('signing_key: "abcdefg"', "abcdefg"),
        ('h["Authorization"] = "Bearer abc.def.ghi"', "abc.def.ghi"),
        ("-----BEGIN RSA PRIVATE KEY----- MIIEow", "MIIEow"),
        ("x = '" + "A" * 48 + "'", "A" * 48),
        ('passwd => "abcdef"', "abcdef"),
        ('secret = "line one', "line one"),
        ('password = b"abcdef"', "abcdef"),
        ('password = "has \\"quote\\" inside"', "inside"),
        ("password != 'hunter2'", "hunter2"),
        ('jwt.encode({"a": 1, "b": 2}, "TopSecretValue")', "TopSecretValue"),
        ("redis://:s3cret@host:6379/0", "s3cret"),
        ("amqp://guest:pa@ss@rabbit/", "pa@ss"),
        ('u = "https://user:pa/ss@host"', "pa/ss"),
        ('password: str = "hunter2xyz"', "hunter2xyz"),
        ('const password: string = "hunter2xyz";', "hunter2xyz"),
        ('password ||= "hunter2xyz"', "hunter2xyz"),
        ('password = os.environ["X"] or "hunter2xyz"', "hunter2xyz"),
        ('secret_key = os.getenv("X", "fallback99")', "fallback99"),
        ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ("Authorization: Bearer abcdefghijklmnop", "abcdefghijklmnop"),
        ('sql.Open("mysql", "root:hunter2xyz@tcp(127.0.0.1:3306)/db")', "hunter2xyz"),
        ("dsn := root:hunter2xyz@tcp(db:3306)/app", "hunter2xyz"),
        ('awsAccessKey = "AKIAIOSFODNN7EXAMPLE"', "AKIAIOSFODNN7EXAMPLE"),
        ('c = AES.new(b"0123456789abcdef", AES.MODE_ECB)', "0123456789abcdef"),
        ('settings["password"] = "hunter2xyz"', "hunter2xyz"),
        ('token = jwt.encode(payload,\t"mysecretkey")', "mysecretkey"),
        ("export API_KEY=abc123def", "abc123def"),
    ]

    def test_values_are_redacted(self):
        for line, secret in self.CASES:
            out = engine.snippet(line)
            self.assertNotIn(secret, out, line)
            self.assertIn("redacted", out, line)

    def test_snippet_edge_cases(self):
        for line, secret in [('x = foo(abcdef"hunter2xyz")', "hunter2xyz"),
                             ('password = "839201"', "839201"),
                             ('token: "a1b2c3d4"', "a1b2c3d4")]:
            self.assertNotIn(secret, engine.snippet(line), line)

    def test_literals_are_hidden_unless_they_name_algorithms(self):
        self.assertEqual(engine.snippet('x = "hello world"'), 'x = "<redacted>"')
        self.assertEqual(engine.snippet('alg = "ES256"'), 'alg = "ES256"')
        self.assertEqual(engine.snippet('alg = "rsa-hunter2"'), 'alg = "<redacted>"')

    def test_crypto_context_stays_readable(self):
        for line in ["rsa.generate_private_key(public_exponent=65537, key_size=2048)",
                     'ctx.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256")',
                     'token = jwt.encode(payload, k, algorithm="RS256")',
                     "# basic usage of RSA keys",
                     "https://example.com:8443/path",
                     'ssl_protocols = "TLSv1.2 TLSv1.3"',
                     'kex = "x25519-mlkem768"',
                     'Cipher(algorithms.AES(key), modes.CBC(iv))',
                     'let k = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng);',
                     'Cipher.getInstance("RSA/ECB/PKCS1Padding")',
                     'Signature.getInstance("SHA256withRSA")',
                     'groups = "X25519MLKEM768:secp256r1"',
                     'GODEBUG: "tlsmlkem=0"']:
            self.assertEqual(engine.snippet(line), line)

    def render_all(self, rep):
        return [output.to_text(rep, show_info=True), output.to_json(rep),
                output.to_sarif(rep), output.to_cbom(rep, "app")]

    def scan_app(self, source, opts=None):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        with open(os.path.join(d, "app.py"), "w") as fh:
            fh.write(source)
        rep = engine.scan(d, opts)
        self.assertTrue(rep.findings, "expected a finding")
        return rep

    APP = 'import jwt\n\ntok = jwt.encode({"a": 1}, "TopSecretValue", algorithm="RS256")\n'

    def test_reports_carry_no_source_by_default(self):
        rep = self.scan_app(self.APP)
        for text in self.render_all(rep):
            self.assertNotIn("TopSecretValue", text)
            self.assertNotIn("jwt.encode", text)

    def test_snippets_option_redacts(self):
        rep = self.scan_app(self.APP, engine.Options(snippets=True))
        rendered = self.render_all(rep)
        for text in rendered:
            self.assertNotIn("TopSecretValue", text)
        # The snippet keeps the algorithm, which is what the finding is about.
        self.assertIn('algorithm="RS256"', rendered[0])
        self.assertIn('algorithm=\\"RS256\\"', rendered[1])

    def test_fingerprints_do_not_depend_on_snippets(self):
        a = self.scan_app(self.APP)
        b = self.scan_app(self.APP, engine.Options(snippets=True))
        self.assertEqual([f.fingerprint for f in a.findings], [f.fingerprint for f in b.findings])

    def test_default_report_hides_secrets_in_values(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        files = {
            "package.json": '{"dependencies": {"jsonwebtoken": '
                            '"git+https://deploy:ghp_SuperSecretTok3n99@github.com/org/jsonwebtoken.git"}}\n',
            ".nvmrc": "lts/hydrogen token=abc123secretXYZ\n",
            "app.py": "from cryptography.hazmat.primitives.asymmetric import rsa\n"
                      "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)"
                      "  # pq-ready: ignore[*] approved by ops, AKIAIOSFODNN7EXAMPLE password=hunter2xyz\n",
            "values.yaml": "ssl_policy: ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06\n",
        }
        for name, text in files.items():
            with open(os.path.join(d, name), "w") as fh:
                fh.write(text)
        rep = engine.scan(d)
        rendered = self.render_all(rep)
        for text in rendered:
            for secret in ("SuperSecretTok3n", "abc123secretXYZ", "AKIAIOSFODNN7EXAMPLE", "hunter2xyz"):
                self.assertNotIn(secret, text)
            self.assertNotIn("generate_private_key", text)
        # Values that are not secrets stay readable.
        self.assertIn("ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06", rendered[0])

    def test_always_hidden_shapes(self):
        cases = [
            ("password: correct horse battery staple", "horse battery"),
            ("token=abc,def", "def"),
            ("password=hunter2(x)", "hunter2"),
            ("git+https://u:p@ss@host/x.tgz", "ss@"),
            ("https://user:pa/ss@host/x", "pa/ss"),
            ("redis://default:s3cr3t'x@host", "s3cr3t"),
            ("https://0123456789abcdef0123456789abcdef01234567@github.com/o/r.git", "0123456789abcdef"),
            ("Authorization: bearer abcdefghijklmnop", "abcdefghijklmnop"),
            ("-----BEGIN PRIVATE KEY----- MIIEow", "MIIEow"),
            ("-----BEGIN PGP PRIVATE KEY BLOCK----- lQOYBF", "lQOYBF"),
            ("DB_PASSWORD=hunter2xyz", "hunter2xyz"),
            ("client_secret: hunter2xyz", "hunter2xyz"),
            ("aws_secret_access_key = hunter2xyz", "hunter2xyz"),
            ("https://x.test/cb?access_token=hunter2xyz", "hunter2xyz"),
            ("X-Api-Key: hunter2xyz", "hunter2xyz"),
            ("dbPassword=hunter2xyz", "hunter2xyz"),
            ("Authorization: Negotiate YIIGhgYJKoZIhvcSAQICAQBuggZ1", "YIIGhgYJ"),
            ('"Authorization": ["Bearer abcdefghijklmnop"]', "abcdefghijklmnop"),
            ("Authorization => 'Bearer abcdefghijkl'", "abcdefghijkl"),
            ("sk-proj-abcdefghijklmnopqrstuvwxyz0123456789", "abcdefghijklmnop"),
            ("see /password=hunter2xyz", "hunter2xyz"),
            ("net use /password:hunter2xyz", "hunter2xyz"),
            ("HTTP_AUTHORIZATION: Negotiate hunter2xyz", "hunter2xyz"),
            ('headers["Authorization"] = "Negotiate hunter2xyz"', "hunter2xyz"),
            ('proxy_set_header Authorization "Negotiate hunter2xyz";', "hunter2xyz"),
            ('{\\"password\\":\\"hunter2xyz\\"}', "hunter2xyz"),
            ("my_db://user:hunter2xyz@host", "hunter2xyz"),
            (":hunter2xyz@tcp(h)/db", "hunter2xyz"),
        ]
        for text, secret in cases:
            self.assertNotIn(secret, engine.redact_value(text), text)
        for text in ["basic configuration", "org/sk-learn-runtime:1",
                     "ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06", "openssl 3.5.1"]:
            self.assertEqual(engine.redact_value(text), text)

    def test_suppression_reason_is_redacted(self):
        src = ('import jwt\n\n# pq-ready: ignore[*] password=hunter2xyz\n'
               'tok = jwt.encode({"a": 1}, k, algorithm="RS256")\n')
        rep = self.scan_app(src)
        self.assertTrue(rep.findings[0].suppressed)
        for text in self.render_all(rep):
            self.assertNotIn("hunter2xyz", text)


if __name__ == "__main__":
    unittest.main()
