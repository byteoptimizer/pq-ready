"""Baseline mode, inline suppressions and --fail-on."""

import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import _paths  # noqa: F401
import pq_scan
from pqready import engine, output

APP = '''from cryptography.hazmat.primitives.asymmetric import ec

def agree(mine, peer):
    return mine.exchange(ec.ECDH(), peer)
'''


class BaselineTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.write("app.py", APP)

    def tearDown(self):
        shutil.rmtree(self.dir)

    def write(self, name, text):
        with open(os.path.join(self.dir, name), "w") as fh:
            fh.write(text)

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = pq_scan.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_fail_on_without_baseline(self):
        code, out, _ = self.cli(self.dir, "--fail-on", "high")
        self.assertEqual(code, 1)
        self.assertIn("py.ecdh", out)

    def test_baseline_accepts_existing_and_catches_new(self):
        base = os.path.join(self.dir, "..", os.path.basename(self.dir) + "-baseline.json")
        try:
            code, _, _ = self.cli(self.dir, "--write-baseline", base)
            self.assertEqual(code, 0)
            code, out, _ = self.cli(self.dir, "--baseline", base, "--fail-on", "high")
            self.assertEqual(code, 0, out)
            self.assertIn("[in baseline]", out)
            # Line shifts do not make old findings new.
            self.write("app.py", "# header\n\n" + APP)
            code, _, _ = self.cli(self.dir, "--baseline", base, "--fail-on", "high")
            self.assertEqual(code, 0)
            # A second identical call on a new line is new.
            self.write("app.py", APP + "\ndef again(a, b):\n    return a.exchange(ec.ECDH(), b)\n")
            code, out, err = self.cli(self.dir, "--baseline", base, "--fail-on", "high")
            self.assertEqual(code, 1, out)
            self.assertIn("1 new finding", err)
        finally:
            os.remove(base)

    def test_baseline_absent_count(self):
        r1 = engine.scan(self.dir)
        fps = {f.fingerprint for f in r1.findings}
        self.write("app.py", "print('no crypto here')\n")
        r2 = engine.scan(self.dir, baseline=fps)
        self.assertEqual(r2.baseline_absent, 1)

    def test_single_file_secret_is_not_opened(self):
        self.write("secrets.yaml", "GODEBUG: tlsmlkem=0\n")
        rep = engine.scan(os.path.join(self.dir, "secrets.yaml"))
        self.assertEqual(rep.files_scanned, 0)
        self.assertEqual(rep.not_opened, ["secrets.yaml"])
        rep = engine.scan(os.path.join(self.dir, "app.py"), engine.Options(excludes=["app.py"]))
        self.assertEqual(rep.files_scanned, 0)

    def test_tool_versions_suppression(self):
        rep = engine.scan(os.path.join(_paths.FIXTURES, "versions", "toolversions"))
        [f] = rep.findings
        self.assertEqual(f.suppressed, "pinned by the hosting vendor")

    def test_scanner_never_writes_into_tree(self):
        before = sorted(os.listdir(self.dir))
        self.cli(self.dir, "--format", "json")
        self.assertEqual(sorted(os.listdir(self.dir)), before)


class SuppressionTest(unittest.TestCase):
    def setUp(self):
        self.report = engine.scan(os.path.join(_paths.FIXTURES, "python"))

    def by_line(self, name):
        return {f.line: f for f in self.report.findings if f.path == name}

    def test_suppressed_findings_stay_visible(self):
        f = self.by_line("suppressed.py")
        self.assertEqual(f[4].suppressed, "interop with a hardware token that only does P-256")
        self.assertEqual(f[5].suppressed, "(no reason given)")
        self.assertIsNone(f[6].suppressed)
        text = output.to_text(self.report)
        self.assertIn("SUPPRESSED IN SOURCE", text)
        self.assertIn("interop with a hardware token", text)

    def test_malformed_suppression_is_reported(self):
        msgs = [u for u in self.report.unchecked if u.path == "suppressed.py"]
        self.assertEqual([u.line for u in msgs], [6])

    def test_suppressed_does_not_fail(self):
        bad = engine.failing(self.report, "high")
        self.assertFalse(any(f.suppressed for f in bad))
        self.assertTrue(any(f.path == "suppressed.py" and f.line == 6 for f in bad))

    def test_suppression_in_sarif(self):
        sarif = json.loads(output.to_sarif(self.report))
        results = sarif["runs"][0]["results"]
        sup = [r for r in results if r["suppressions"]]
        self.assertEqual(len(sup), 2)
        self.assertEqual(sup[0]["suppressions"][0]["kind"], "inSource")


class TestContextTest(unittest.TestCase):
    def test_test_code_is_capped_at_low(self):
        rep = engine.scan(os.path.join(_paths.FIXTURES, "python"))
        [f] = [f for f in rep.findings if f.path == "tests/test_wrap.py"]
        self.assertEqual((f.tier, f.context), ("low", "test"))
        self.assertFalse(engine.failing(rep, "medium") and any(x.path == f.path for x in engine.failing(rep, "medium")))


if __name__ == "__main__":
    unittest.main()
