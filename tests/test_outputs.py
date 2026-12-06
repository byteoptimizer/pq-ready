"""Structural validity of JSON, SARIF 2.1.0 and CycloneDX 1.6 output.

The checks follow the required properties and enumerations of the official
schemas (OASIS SARIF 2.1.0, CycloneDX bom-1.6.schema.json) without
downloading them, so the tests stay offline.
"""

import json
import re
import unittest

import _paths  # noqa: F401
from pqready import engine, output

SARIF_LEVELS = {"none", "note", "warning", "error"}
SARIF_BASELINE = {"new", "unchanged", "updated", "absent"}
CDX_TYPES = {"application", "framework", "library", "container", "platform", "operating-system", "device",
             "device-driver", "firmware", "file", "machine-learning-model", "data", "cryptographic-asset"}
CDX_ASSET = {"algorithm", "certificate", "protocol", "related-crypto-material"}
CDX_PRIMITIVE = {"drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf",
                 "key-agree", "kem", "ae", "combiner", "other", "unknown"}
CDX_FUNCS = {"generate", "keygen", "encrypt", "decrypt", "digest", "tag", "keyderive", "sign", "verify",
             "encapsulate", "decapsulate", "other", "unknown"}
CDX_ENV = {"software-plain-ram", "software-encrypted-ram", "software-tee", "hardware", "other", "unknown"}
CDX_PLATFORM = {"generic", "x86_32", "x86_64", "armv7-a", "armv7-m", "armv8-a", "armv8-m", "armv9-a", "armv9-m",
                "s390x", "ppc64", "ppc64le", "other", "unknown"}
CDX_MODE = {"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr", "other", "unknown"}
CDX_PROTO = {"tls", "ssh", "ipsec", "ike", "sstp", "wpa", "other", "unknown"}
SERIAL = re.compile(r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class OutputTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = engine.scan(_paths.FIXTURES, engine.Options(excludes=["*.expect"]), baseline=set())

    def test_json_roundtrip(self):
        doc = json.loads(output.to_json(self.report))
        self.assertEqual(doc["tool"]["name"], "pq-ready")
        self.assertEqual(len(doc["findings"]), len(self.report.findings))
        for f in doc["findings"]:
            self.assertIn(f["tier"], ("high", "medium", "low", "info"))
            self.assertTrue(f["fingerprint"])

    def test_sarif_structure(self):
        doc = json.loads(output.to_sarif(self.report))
        self.assertEqual(doc["version"], "2.1.0")
        self.assertTrue(doc["$schema"])
        self.assertEqual(set(doc), {"$schema", "version", "runs"})
        run = doc["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "pq-ready")
        ids = [r["id"] for r in driver["rules"]]
        self.assertEqual(len(ids), len(set(ids)))
        for r in driver["rules"]:
            for key in ("shortDescription", "fullDescription", "help"):
                self.assertTrue(r[key]["text"])
            self.assertIn(r["defaultConfiguration"]["level"], {"note", "warning", "error"})
            sev = float(r["properties"]["security-severity"])
            self.assertTrue(0.0 < sev <= 10.0)
        has_sup = [bool(r.get("suppressions") is not None) for r in run["results"]]
        self.assertTrue(all(has_sup), "suppressions must be set on all results or none")
        for res in run["results"]:
            self.assertTrue(res["message"]["text"])
            self.assertIn(res["level"], SARIF_LEVELS)
            self.assertEqual(ids[res["ruleIndex"]], res["ruleId"])
            loc = res["locations"][0]["physicalLocation"]
            self.assertTrue(loc["artifactLocation"]["uri"])
            self.assertFalse(loc["artifactLocation"]["uri"].startswith("/"))
            self.assertGreaterEqual(loc["region"]["startLine"], 1)
            self.assertTrue(res["partialFingerprints"])
            self.assertIn(res["baselineState"], SARIF_BASELINE)
            for s in res["suppressions"]:
                self.assertIn(s["kind"], {"inSource", "external"})
                self.assertIn(s["status"], {"accepted", "underReview", "rejected"})

    def test_sarif_has_no_info(self):
        doc = json.loads(output.to_sarif(self.report))
        self.assertFalse(any(r["properties"]["tier"] == "info" for r in doc["runs"][0]["results"]))

    def test_cbom_structure(self):
        doc = json.loads(output.to_cbom(self.report, "fixtures"))
        self.assertEqual(doc["bomFormat"], "CycloneDX")
        self.assertEqual(doc["specVersion"], "1.6")
        self.assertRegex(doc["serialNumber"], SERIAL)
        self.assertGreaterEqual(doc["version"], 1)
        self.assertRegex(doc["metadata"]["timestamp"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(set(doc["metadata"]["tools"]), {"components"})
        refs = []
        assets = 0
        for c in doc["components"]:
            self.assertIn(c["type"], CDX_TYPES)
            self.assertTrue(c["name"])
            refs.append(c["bom-ref"])
            if c["type"] != "cryptographic-asset":
                continue
            assets += 1
            cp = c["cryptoProperties"]
            self.assertIn(cp["assetType"], CDX_ASSET)
            if cp["assetType"] == "algorithm":
                ap = cp["algorithmProperties"]
                self.assertIn(ap["primitive"], CDX_PRIMITIVE)
                self.assertIn(ap["executionEnvironment"], CDX_ENV)
                self.assertIn(ap["implementationPlatform"], CDX_PLATFORM)
                self.assertTrue(set(ap["cryptoFunctions"]) <= CDX_FUNCS)
                if "mode" in ap:
                    self.assertIn(ap["mode"], CDX_MODE)
                if "nistQuantumSecurityLevel" in ap:
                    self.assertIn(ap["nistQuantumSecurityLevel"], range(0, 7))
                allowed = {"primitive", "parameterSetIdentifier", "curve", "executionEnvironment", "implementationPlatform",
                           "certificationLevel", "mode", "padding", "cryptoFunctions", "classicalSecurityLevel",
                           "nistQuantumSecurityLevel"}
                self.assertTrue(set(ap) <= allowed, set(ap) - allowed)
            if cp["assetType"] == "protocol":
                self.assertIn(cp["protocolProperties"]["type"], CDX_PROTO)
            for occ in c["evidence"]["occurrences"]:
                self.assertTrue(occ["location"])
                self.assertGreaterEqual(occ["line"], 0)
                self.assertTrue(set(occ) <= {"bom-ref", "location", "line", "offset", "symbol", "additionalContext"})
        self.assertEqual(len(refs), len(set(refs)), "bom-ref values must be unique")
        self.assertGreater(assets, 5)

    def test_cbom_marks_pq_levels(self):
        doc = json.loads(output.to_cbom(self.report, "fixtures"))
        levels = {c["name"]: c["cryptoProperties"]["algorithmProperties"].get("nistQuantumSecurityLevel")
                  for c in doc["components"] if c["type"] == "cryptographic-asset"
                  and c["cryptoProperties"]["assetType"] == "algorithm"}
        self.assertEqual(levels.get("X25519MLKEM768"), 3)
        self.assertEqual(levels.get("RSA"), 0)


if __name__ == "__main__":
    unittest.main()
