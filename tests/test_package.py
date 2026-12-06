"""Packaging and documentation checks: manifests, SKILL.md frontmatter, links,
sources, house style and the scanner's no-network promise."""

import ast
import json
import os
import re
import unittest

import _paths
from pqready import rules  # noqa: F401  (registers code rules)
from pqready import configs, versions  # noqa: F401  (registers config and version rules)
from pqready.model import RULE_INFO

REPO = _paths.REPO
SKILL = _paths.SKILL
TEXT_EXT = {".md", ".py", ".json", ".yml", ".yaml", ".txt", ".toml", ".cfg", ".conf", ".go", ".rs", ".js", ".mjs",
            ".ts", ".java", ".kt", ".cs", ".php", ".rb", ".tf", ".sh", ".expect", ""}


def repo_files():
    for dirpath, dirnames, files in os.walk(REPO):
        dirnames[:] = [d for d in dirnames if d not in (".git", "__pycache__")]
        for fn in files:
            yield os.path.join(dirpath, fn)


def frontmatter(path):
    text = open(path, encoding="utf-8").read()
    m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    assert m, "no frontmatter"
    fields, current = {}, None
    for line in m.group(1).split("\n"):
        if re.match(r"^\w[\w-]*:", line):
            key, _, value = line.partition(":")
            fields[key] = value.strip()
            current = key
        elif current:
            fields[current] += "\n" + line
    return fields, text[m.end():]


class ManifestTest(unittest.TestCase):
    def test_plugin_and_marketplace(self):
        plugin = json.load(open(os.path.join(REPO, ".claude-plugin", "plugin.json")))
        market = json.load(open(os.path.join(REPO, ".claude-plugin", "marketplace.json")))
        self.assertEqual(plugin["name"], "pq-ready")
        self.assertEqual(market["plugins"][0]["name"], plugin["name"])
        self.assertEqual(market["plugins"][0]["source"], "./")
        self.assertTrue(market["owner"]["name"])
        self.assertNotIn("version", market["plugins"][0], "set the version in plugin.json only")
        for key in ("hooks", "mcpServers", "commands", "agents", "lspServers"):
            self.assertNotIn(key, plugin)

    def test_nothing_runs_on_install(self):
        for path in (".mcp.json", "hooks", "bin", "commands", "agents", "settings.json"):
            self.assertFalse(os.path.exists(os.path.join(REPO, path)), path)


class SkillTest(unittest.TestCase):
    def test_frontmatter(self):
        fields, body = frontmatter(os.path.join(SKILL, "SKILL.md"))
        self.assertEqual(fields["name"], os.path.basename(SKILL))
        self.assertRegex(fields["name"], r"^[a-z0-9]+(-[a-z0-9]+)*$")
        self.assertLessEqual(len(fields["name"]), 64)
        self.assertLessEqual(len(fields["description"]), 1024)
        self.assertNotRegex(fields["description"], r"<[^>]+>")
        self.assertLessEqual(len(fields.get("compatibility", "")), 500)
        self.assertEqual(fields.get("license"), "MIT")
        self.assertLess(len(body.split("\n")), 500)

    def test_links_resolve(self):
        for dirpath, _, files in os.walk(SKILL):
            for fn in files:
                if not fn.endswith(".md"):
                    continue
                path = os.path.join(dirpath, fn)
                for target in re.findall(r"\]\(([^)#\s]+)\)", open(path, encoding="utf-8").read()):
                    if target.startswith("http"):
                        continue
                    self.assertTrue(os.path.exists(os.path.normpath(os.path.join(dirpath, target))), (path, target))

    def test_references_cite_sources_with_dates(self):
        refs = os.path.join(SKILL, "references")
        for fn in os.listdir(refs):
            if fn in ("report-template.md", "scanner.md"):
                continue  # no external facts
            text = open(os.path.join(refs, fn), encoding="utf-8").read()
            self.assertIn("checked on 2026-", text.lower(), fn)
            self.assertRegex(text, r"https://", fn)

    def test_every_rule_documented_and_referenced(self):
        doc = open(os.path.join(SKILL, "references", "scanner.md"), encoding="utf-8").read()
        for rid, info in RULE_INFO.items():
            self.assertTrue("`%s`" % rid in doc, "rule %s missing from references/scanner.md" % rid)
            self.assertTrue(os.path.exists(os.path.join(SKILL, info.ref)), (rid, info.ref))
            for text in (info.title, info.reason, info.fix):
                self.assertNotIn("quantum-safe", text.lower())


class StyleTest(unittest.TestCase):
    def test_no_em_or_en_dashes(self):
        bad = []
        for path in repo_files():
            if os.path.splitext(path)[1] not in TEXT_EXT:
                continue
            text = open(path, encoding="utf-8", errors="replace").read()
            for ch in (chr(0x2014), chr(0x2013)):  # em dash, en dash
                if ch in text:
                    bad.append((os.path.relpath(path, REPO), hex(ord(ch))))
        self.assertEqual(bad, [])

    def test_license_and_credit(self):
        with open(os.path.join(REPO, "LICENSE")) as fh:
            self.assertIn("Copyright (c) 2026 Byte Optimizer LLC", fh.read())
        readme = open(os.path.join(REPO, "README.md"), encoding="utf-8").read()
        for url in ("https://byteoptimizer.com", "https://onscanner.com"):
            self.assertIn(url, readme)


class NoNetworkTest(unittest.TestCase):
    """The scanner must not be able to reach the network or run programs."""

    FORBIDDEN = {"socket", "ssl", "urllib", "http", "subprocess", "ftplib", "smtplib", "asyncio", "requests"}

    def test_scanner_imports(self):
        scripts = _paths.SCRIPTS
        files = [os.path.join(scripts, "pq_scan.py")] + [
            os.path.join(scripts, "pqready", f) for f in os.listdir(os.path.join(scripts, "pqready"))
            if f.endswith(".py") and f != "probe.py"]
        for path in files:
            tree = ast.parse(open(path, encoding="utf-8").read())
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [a.name.split(".")[0] for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    names = [node.module.split(".")[0]]
                for n in names:
                    self.assertNotIn(n, self.FORBIDDEN, (path, n))

    def test_scripts_use_only_the_standard_library(self):
        allowed_local = {"pqready", "_paths"}
        import sys
        stdlib = getattr(sys, "stdlib_module_names", None)
        if stdlib is None:
            self.skipTest("needs Python 3.10+ for sys.stdlib_module_names")
        for dirpath, _, files in os.walk(_paths.SCRIPTS):
            for fn in files:
                if not fn.endswith(".py"):
                    continue
                tree = ast.parse(open(os.path.join(dirpath, fn), encoding="utf-8").read())
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        mods = [a.name.split(".")[0] for a in node.names]
                    elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                        mods = [node.module.split(".")[0]]
                    else:
                        continue
                    for mod in mods:
                        self.assertTrue(mod in stdlib or mod in allowed_local or mod == "__future__", (fn, mod))


if __name__ == "__main__":
    unittest.main()
