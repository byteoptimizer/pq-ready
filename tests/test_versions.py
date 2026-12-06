"""Version awareness: the version alone often decides whether hybrid key
exchange is on. Unknown versions must show up as "could not check"."""

import os
import unittest

import _paths  # noqa: F401
from pqready import engine, versions
from pqready.model import FileResult


def run(kind, rel, text):
    return engine.scan_file(rel, text, kind, set())


class GoTest(unittest.TestCase):
    def test_go_line_thresholds(self):
        for line, expect in (("go 1.23", True), ("go 1.23.4", True), ("go 1.24", False), ("go 1.26.1", False), ("go 1.9", True)):
            res = FileResult()
            versions.check_gomod("go.mod", "module m\n\n%s\n" % line, res)
            self.assertEqual(any(f.rule_id == "go.version-old" for f in res.findings), expect, line)

    def test_godebug_default_below_124(self):
        res = FileResult()
        versions.check_gomod("go.mod", "module m\ngo 1.25\ngodebug default=go1.22\n", res)
        self.assertEqual([f.rule_id for f in res.findings], ["go.godebug-off"])

    def test_godebug_unrelated_setting_is_fine(self):
        res = FileResult()
        versions.check_gomod("go.mod", "module m\ngo 1.25\ngodebug (\n\thttp2client=0\n\tdefault=go1.25\n)\n", res)
        self.assertEqual(res.findings, [])


class DockerTest(unittest.TestCase):
    def test_os_from_tags(self):
        cases = {
            ("python", "3.12-slim-bookworm"): ("debian", "12"),
            ("python", "3.13-trixie"): ("debian", "13"),
            ("node", "22-alpine3.21"): ("alpine", "3.21"),
            ("debian", "bookworm-slim"): ("debian", "12"),
            ("debian", "12.7"): ("debian", "12"),
            ("ubuntu", "noble"): ("ubuntu", "24.04"),
            ("ubuntu", "26.04"): ("ubuntu", "26.04"),
            ("mcr.microsoft.com/dotnet/aspnet", "10.0-noble"): ("ubuntu", "24.04"),
            ("python", "3.12-slim"): None,
            ("alpine", "latest"): None,
        }
        for (name, tag), want in cases.items():
            self.assertEqual(versions.image_os(name, tag), want, (name, tag))

    def test_floating_tag_is_could_not_check(self):
        res = run(("dockerfile", "dockerfile"), "Dockerfile", "FROM python:3.12-slim\n")
        self.assertEqual(res.findings, [])
        self.assertEqual(len(res.unchecked), 1)
        self.assertIn("does not pin the OS release", res.unchecked[0].why)

    def test_unknown_os_release_is_could_not_check(self):
        res = run(("dockerfile", "dockerfile"), "Dockerfile", "FROM alpine:3.18\n")
        self.assertEqual(res.findings, [])
        self.assertIn("not in the verified OpenSSL table", res.unchecked[0].why)

    def test_only_final_stage_os_counts(self):
        res = run(("dockerfile", "dockerfile"), "Dockerfile",
                  "FROM debian:bookworm AS build\nRUN make\nFROM debian:trixie-slim\n")
        self.assertEqual(res.findings, [])

    def test_stage_reference_follows_parent(self):
        res = run(("dockerfile", "dockerfile"), "Dockerfile",
                  "FROM ubuntu:22.04 AS base\nRUN apt-get update\nFROM base\nCMD [\"app\"]\n")
        self.assertEqual([(f.rule_id, f.line) for f in res.findings], [("docker.openssl-old", 3)])

    def test_registry_prefix_and_digest(self):
        res = run(("dockerfile", "dockerfile"), "Dockerfile",
                  "FROM docker.io/library/nginx:1.27-bookworm@sha256:abc\n")
        self.assertEqual([(f.rule_id, f.tier) for f in res.findings], [("docker.openssl-old", "high")])

    def test_platform_flag_and_arg_default(self):
        res = run(("dockerfile", "dockerfile"), "Dockerfile",
                  "ARG NODE=20.18.0\nFROM --platform=linux/amd64 node:${NODE}-bookworm-slim\n")
        self.assertEqual([f.rule_id for f in res.findings], ["node.version-old"])

    def test_inline_default_in_from(self):
        res = run(("dockerfile", "dockerfile"), "Dockerfile", "FROM node:${NODE_VERSION:-18}\n")
        self.assertEqual([f.rule_id for f in res.findings], ["node.version-old"])
        res = run(("dockerfile", "dockerfile"), "Dockerfile", "ARG NODE_VERSION=24.6.0\nFROM node:${NODE_VERSION:-18}\n")
        self.assertEqual(res.findings, [])

    def test_final_stage_variable_listed_once(self):
        res = run(("dockerfile", "dockerfile"), "Dockerfile", "FROM node:${V}\n")
        self.assertEqual(len(res.unchecked), 1)
        res = run(("dockerfile", "dockerfile"), "Dockerfile", "FROM node:${V} AS base\nRUN x\nFROM base\n")
        self.assertEqual(len(res.unchecked), 1)

    def test_scratch_final_stage(self):
        res = run(("dockerfile", "dockerfile"), "Dockerfile", "FROM golang:1.25 AS b\nFROM scratch\n")
        self.assertEqual(res.findings, [])


class NodeTest(unittest.TestCase):
    def test_status_table(self):
        st = versions.node_status
        self.assertEqual(st((22, 19, 0)), "no")
        self.assertEqual(st((22, 20, 0)), "yes")
        self.assertEqual(st((24, 4, 1)), "no")
        self.assertEqual(st((24, 5, 0)), "yes")
        self.assertEqual(st((23, 11, 0)), "no")
        self.assertEqual(st((20, 19, 0)), "no")
        self.assertEqual(st((26,)), "yes")  # every 26.x bundles OpenSSL 3.5
        self.assertEqual(st((25,)), "yes")
        self.assertEqual(st((24,)), "floating")
        self.assertEqual(st((22,)), "floating")
        self.assertEqual(st((27, 0, 0)), "unknown")

    def test_lts_alias_is_could_not_check(self):
        res = run(("nodever", ""), ".nvmrc", "lts/*\n")
        self.assertEqual(res.findings, [])
        self.assertEqual(len(res.unchecked), 1)

    def test_engines_range_is_inventory_only(self):
        res = run(("packagejson", ""), "package.json", '{"engines": {"node": ">=18"}}')
        self.assertEqual(res.findings, [])
        self.assertEqual(res.facts[0].name, "Node.js (engines range)")


class LockfileTest(unittest.TestCase):
    def lock(self, *pkgs):
        return "version = 3\n\n" + "\n".join('[[package]]\nname = "%s"\nversion = "%s"\n' % p for p in pkgs)

    def test_rustls_thresholds(self):
        cases = [
            ((("rustls", "0.21.12"), ("ring", "0.17.8")), "rust.rustls-old"),
            ((("rustls", "0.23.22"), ("aws-lc-rs", "1.12.0")), "rust.rustls-old"),
            ((("rustls", "0.23.27"), ("aws-lc-rs", "1.13.0")), None),
            ((("rustls", "0.23.31"), ("ring", "0.17.8")), "rust.rustls-ring-only"),
            ((("rustls", "0.23.31"), ("ring", "0.17.8"), ("aws-lc-rs", "1.13.0")), None),
        ]
        for pkgs, want in cases:
            res = run(("cargolock", ""), "Cargo.lock", self.lock(*pkgs))
            got = [f.rule_id for f in res.findings]
            self.assertEqual(got, [want] if want else [], pkgs)

    def test_cargo_manifest_runtime_use(self):
        use = versions.cargo_manifest_uses_rustls
        self.assertTrue(use('[dependencies]\nrustls = "0.23"\n'))
        self.assertTrue(use('[dependencies]\nreqwest = { version = "0.12", features = ["rustls-tls"] }\n'))
        self.assertTrue(use("[target.'cfg(unix)'.dependencies]\ntokio-rustls = \"0.26\"\n"))
        self.assertTrue(use('[dependencies.sqlx]\nversion = "0.8"\nfeatures = ["runtime-tokio-rustls"]\n'))
        self.assertFalse(use('[dependencies]\nreqwest = "0.12" # rustls is not used\n[dev-dependencies]\nrustls = "0.23"\n'))
        self.assertFalse(use('[build-dependencies]\nrustls = "0.23"\n'))

    def test_cargo_manifest_edge_cases(self):
        use = versions.cargo_manifest_uses_rustls
        self.assertTrue(use('[dependencies]\nureq = "2"\n'))
        self.assertFalse(use('[dependencies]\nserde = "1"\n[[bin]]\nname = "rustls-demo"\n'))
        # Conservative: an optional dependency that mentions rustls still counts.
        self.assertTrue(use('[dependencies]\nreqwest = { version = "0.12", features = ["rustls-tls"], optional = true }\n'))
        self.assertTrue(use('[dependencies]\nreqwest = { version = "0.12", default-features = false, features = [\n  "json",\n  "rustls-tls",\n] }\n'))
        self.assertTrue(use('[dependencies]\nreqwest.version = "0.12"\nreqwest.features = ["rustls-tls"]\n'))
        self.assertTrue(use('[dependencies]\n"rustls" = "0.21"\n'))
        self.assertTrue(use('[dependencies]\nreqwest = { version = "0.12", default-features = false }\n[features]\ndefault = ["tls"]\ntls = ["reqwest/rustls-tls"]\n'))
        root = '[workspace]\nmembers = ["app"]\n[workspace.dependencies]\nreqwest = { version = "0.12", features = ["rustls-tls"] }\n'
        self.assertTrue(versions.cargo_workspace_uses_rustls([root, '[dependencies]\nreqwest.workspace = true\n']))
        self.assertFalse(use('[dependencies]\nreqwest = "0.12"\n[dev-dependencies]\nrustls = "0.23"\n[build-dependencies]\nhyper-rustls = "0.27"\n'))

    def test_lockfile_without_runtime_rustls_is_could_not_check(self):
        rep = engine.scan(os.path.join(_paths.FIXTURES, "versions", "rust_devonly"))
        self.assertEqual(rep.findings, [])
        self.assertEqual(len(rep.unchecked), 1)
        self.assertIn("cargo tree -i rustls", rep.unchecked[0].why)
        self.assertEqual([x.hybrid_tls for x in rep.facts if x.name == "rustls"], ["unknown"])

    def test_two_versions_of_a_crate_keep_their_own_lines(self):
        res = run(("cargolock", ""), "Cargo.lock", self.lock(("ring", "0.16.20"), ("ring", "0.17.14")))
        self.assertEqual(sorted(f.line for f in res.facts if f.name == "ring"), [5, 9])

    def test_python_cryptography_note(self):
        res = run(("pydeps", ""), "requirements.txt", "cryptography==46.0.3\nrequests>=2\n")
        self.assertEqual(res.findings, [])
        self.assertIn("48.0.0", res.facts[0].note)

    def test_poetry_lock(self):
        res = run(("pydeps", ""), "poetry.lock", '[[package]]\nname = "cryptography"\nversion = "51.0.1"\n')
        self.assertEqual(res.facts[0].version, "51.0.1")
        self.assertEqual(res.facts[0].note, "")


class SettingsTest(unittest.TestCase):
    def test_envoy_curves_inline_and_list(self):
        res = run(("settings", "hash"), "envoy.yaml",
                  "tls_params:\n  ecdh_curves: [X25519, P-256]\nother:\n  ecdh_curves:\n    - X25519MLKEM768\n    - X25519\n")
        self.assertEqual([(f.rule_id, f.line) for f in res.findings], [("cfg.envoy-curves", 2)])

    def test_compose_images(self):
        rep = engine.scan(os.path.join(_paths.FIXTURES, "versions", "compose"))
        self.assertEqual(sorted((f.rule_id, f.line) for f in rep.findings),
                         [("docker.openssl-old", 3), ("node.version-old", 9)])
        self.assertEqual([(u.line, u.what) for u in rep.unchecked], [(11, "redis:7")])

    def test_ci_pipelines_are_not_runtime_images(self):
        for name in (".gitlab-ci.yml", ".circleci/config.yml", "bitbucket-pipelines.yml", "azure-pipelines.yml",
                     ".github/workflows/docker-compose.yml"):
            res = run(("settings", "hash"), name, "services:\n  db:\n    image: node:18\n")
            self.assertEqual((res.findings, res.unchecked), ([], []), name)
        res = run(("settings", "hash"), "values.yaml", "image: node:18\n")
        self.assertEqual(res.findings, [])

    def test_stack_and_prefixed_compose_files(self):
        for name in ("docker-stack.yml", "deploy/dev.docker-compose.yml"):
            res = run(("settings", "hash"), name, "services:\n  web:\n    image: node:18.20.0\n")
            self.assertEqual([f.rule_id for f in res.findings], ["node.version-old"], name)

    def test_kubernetes_manifest_images(self):
        text = "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: web\n          image: node:20.19.0\n"
        res = run(("settings", "hash"), "k8s/web.yaml", text)
        self.assertEqual([(f.rule_id, f.line) for f in res.findings], [("node.version-old", 8)])
        res = run(("settings", "hash"), "compose.prod.yaml", "services:\n  web:\n    image: node:20.19.0\n")
        self.assertEqual([f.rule_id for f in res.findings], ["node.version-old"])

    def test_elb_pq_policy_is_fine(self):
        res = run(("settings", "hash"), "lb.yaml", "SslPolicy: ELBSecurityPolicy-TLS13-1-3-PQ-2025-09\n")
        self.assertEqual(res.findings, [])


if __name__ == "__main__":
    unittest.main()
