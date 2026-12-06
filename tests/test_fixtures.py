"""Every fixture file declares the findings it must produce.

Annotations live in comments:
  pq-expect: rule.id=tier, other.rule=tier   on the line that must fire
  pq-expect-next: rule.id=tier               on its own line, for the next line
  pq-expect-prev: rule.id=tier               for the previous line
Files without comments use a sidecar "<name>.expect" with lines "rule.id@line=tier".

The comparison is exact: a finding that is not declared fails the test
(false positive), and a declared finding that does not appear fails it too
(false negative). Lines without annotations are near misses that must stay
silent.
"""

import os
import re
import unittest
from collections import defaultdict

import _paths  # noqa: F401
from pqready import engine

ANN = re.compile(r"pq-expect(-next|-prev)?:\s*([\w.=,\s-]+?)\s*(?:$|\*/|-->|#)")


def _parse(spec):
    out = set()
    for item in spec.split(","):
        item = item.strip()
        if not item:
            continue
        rule, _, tier = item.partition("=")
        out.add((rule.strip(), tier.strip() or None))
    return out


def expected_findings(root):
    exp = defaultdict(set)  # rel path -> {(line, rule, tier)}
    for dirpath, _, files in os.walk(root):
        for fn in files:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if fn.endswith(".expect"):
                target = rel[: -len(".expect")]
                with open(full, encoding="utf-8") as fh:
                    for raw in fh:
                        raw = raw.strip()
                        if raw:
                            rule_line, _, tier = raw.partition("=")
                            rule, _, line = rule_line.partition("@")
                            exp[target].add((int(line), rule, tier or None))
                continue
            with open(full, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().split("\n")
            for i, line in enumerate(lines, 1):
                for m in ANN.finditer(line):
                    offset = {"-next": 1, "-prev": -1}.get(m.group(1) or "", 0)
                    for rule, tier in _parse(m.group(2)):
                        exp[rel].add((i + offset, rule, tier))
    return exp


class FixtureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = engine.scan(_paths.FIXTURES, engine.Options(excludes=["*.expect"]))
        cls.expected = expected_findings(_paths.FIXTURES)

    def test_every_fixture_matches_exactly(self):
        actual = defaultdict(set)
        for f in self.report.findings:
            actual[f.path].add((f.line, f.rule_id, f.tier))
        problems = []
        for path in sorted(set(actual) | set(self.expected)):
            exp = self.expected.get(path, set())
            got = actual.get(path, set())
            exp_loose = {(l, r) for l, r, _ in exp}
            got_loose = {(l, r) for l, r, _ in got}
            for line, rule in sorted(got_loose - exp_loose):
                tier = next(t for l, r, t in got if (l, r) == (line, rule))
                problems.append("unexpected (false positive) %s:%d %s=%s" % (path, line, rule, tier))
            for line, rule in sorted(exp_loose - got_loose):
                problems.append("missing (false negative) %s:%d %s" % (path, line, rule))
            for line, rule, tier in exp:
                if tier and (line, rule) in got_loose:
                    got_tier = next(t for l, r, t in got if (l, r) == (line, rule))
                    if got_tier != tier:
                        problems.append("wrong tier %s:%d %s: expected %s, got %s" % (path, line, rule, tier, got_tier))
        self.assertEqual(problems, [], "\n" + "\n".join(problems))

    def test_near_miss_files_are_silent(self):
        noisy = [f for f in self.report.findings if "near" in f.path]
        self.assertEqual(noisy, [], [(f.path, f.line, f.rule_id) for f in noisy])

    def test_coverage_of_languages_and_formats(self):
        dirs = {p.split("/")[0] for p in self.expected}
        for d in ("python", "go", "rust", "js", "java", "kotlin", "csharp", "php", "ruby", "configs", "versions"):
            self.assertIn(d, dirs)


if __name__ == "__main__":
    unittest.main()
