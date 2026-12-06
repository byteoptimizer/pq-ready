"""Output formats: human text, JSON, SARIF 2.1.0 and a CycloneDX 1.6 CBOM."""

import datetime
import json
import uuid
from collections import OrderedDict
from typing import Dict, List, Tuple

from .engine import Report
from .model import RULE_INFO, TIER_MEANING, TIERS, Finding

INFO_URI = "https://github.com/byteoptimizer/pq-ready"


def _counts(findings: List[Finding]) -> Dict[str, int]:
    out = {t: 0 for t in TIERS}
    for f in findings:
        if not f.suppressed:
            out[f.tier] += 1
    return out


def summary(report: Report) -> Dict[str, object]:
    active = [f for f in report.findings if not f.suppressed]
    return {
        "files_scanned": report.files_scanned,
        "by_tier": _counts(report.findings),
        "new": sum(1 for f in active if f.baseline_state == "new" and f.tier != "info"),
        "in_baseline": sum(1 for f in active if f.baseline_state == "unchanged"),
        "suppressed": sum(1 for f in report.findings if f.suppressed),
        "baseline_absent": report.baseline_absent,
        "could_not_check": len(report.unchecked),
        "not_opened": len(report.not_opened),
    }


# --------------------------------------------------------------- text
def to_text(report: Report, show_info: bool = False) -> str:
    s = summary(report)
    c = s["by_tier"]  # type: ignore[index]
    out: List[str] = []
    out.append("pq-ready %s scan of %s" % (report.version, report.root))
    line = "Scanned %d files. Findings: %d high, %d medium, %d low." % (
        report.files_scanned, c["high"], c["medium"], c["low"])
    if s["suppressed"]:
        line += " %d suppressed in source (listed below)." % s["suppressed"]
    out.append(line)
    if report.baseline_used:
        out.append("Baseline: %d new, %d already in the baseline, %d baseline entries no longer found." % (
            s["new"], s["in_baseline"], s["baseline_absent"]))
    out.append("")
    for tier in ("high", "medium", "low") + (("info",) if show_info else ()):
        items = [f for f in report.findings if f.tier == tier and not f.suppressed]
        if not items:
            continue
        out.append("%s (%d): %s" % (tier.upper(), len(items), TIER_MEANING[tier]))
        groups: "OrderedDict[Tuple[str, str], List[Finding]]" = OrderedDict()
        for f in items:
            groups.setdefault((f.rule_id, f.title), []).append(f)
        for (rule_id, title), fs in groups.items():
            out.append("  %s  %s" % (rule_id, title))
            out.append("    why: %s" % fs[0].reason)
            out.append("    fix: %s (see %s)" % (fs[0].fix, fs[0].ref))
            for f in fs:
                tag = " [in baseline]" if f.baseline_state == "unchanged" else ""
                tag += " [test]" if f.context == "test" else ""
                det = "  (%s)" % f.detail if f.detail else ""
                out.append("    %s:%d%s%s" % (f.path, f.line, tag, det))
                if f.snippet:
                    out.append("        %s" % f.snippet)
        out.append("")
    sup = [f for f in report.findings if f.suppressed]
    if sup:
        out.append("SUPPRESSED IN SOURCE (%d), shown so nothing is hidden; not counted for --fail-on:" % len(sup))
        for f in sup:
            out.append("  %s:%d  %s [%s]  reason: %s" % (f.path, f.line, f.rule_id, f.tier, f.suppressed))
        out.append("")
    if report.unchecked:
        out.append("COULD NOT CHECK (%d):" % len(report.unchecked))
        for u in report.unchecked:
            out.append("  %s:%d  %s. %s" % (u.path, u.line, u.what, u.why))
        out.append("")
    info = [f for f in report.findings if f.tier == "info" and not f.suppressed]
    # Base images are listed in JSON and the CBOM; the OS and runtime lines carry the meaning.
    facts = [x for x in report.facts if x.kind != "image"]
    if facts or (info and not show_info):
        out.append("INVENTORY:")
        for fact in facts:
            hy = "" if fact.hybrid_tls in ("n/a",) else "  hybrid TLS: %s" % fact.hybrid_tls
            note = "  (%s)" % fact.note if fact.note else ""
            out.append("  %-10s %s %s  %s:%d%s%s" % (fact.kind, fact.name, fact.version, fact.path, fact.line, hy, note))
        if info and not show_info:
            algs: Dict[str, int] = {}
            for f in info:
                algs[f.algorithm] = algs.get(f.algorithm, 0) + 1
            out.append("  post-quantum already referenced: " + ", ".join("%s (%d)" % kv for kv in sorted(algs.items())))
        out.append("")
    if report.not_opened:
        out.append("NOT OPENED (%d): key, certificate or secret files. The scanner never reads them; check their algorithms by hand." % len(report.not_opened))
        for p in report.not_opened[:25]:
            out.append("  " + p)
        if len(report.not_opened) > 25:
            out.append("  ... and %d more (see --format json)" % (len(report.not_opened) - 25))
        out.append("")
    if report.skipped:
        parts = ["%d %s" % (len(v), k) for k, v in sorted(report.skipped.items())]
        out.append("Skipped: " + ", ".join(parts) + ".")
    return "\n".join(out).rstrip() + "\n"


# --------------------------------------------------------------- JSON
def to_json(report: Report) -> str:
    doc = {
        "tool": {"name": "pq-ready", "version": report.version},
        "root": report.root,
        "summary": summary(report),
        "findings": [f.to_dict() for f in report.findings],
        "facts": [x.to_dict() for x in report.facts],
        "could_not_check": [u.to_dict() for u in report.unchecked],
        "not_opened": report.not_opened,
        "skipped": report.skipped,
    }
    return json.dumps(doc, indent=2) + "\n"


# --------------------------------------------------------------- SARIF
SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}
SECURITY_SEVERITY = {"high": "7.5", "medium": "5.0", "low": "2.0"}


def to_sarif(report: Report) -> str:
    findings = [f for f in report.findings if f.tier != "info"]
    rule_ids = sorted({f.rule_id for f in findings})
    index = {rid: i for i, rid in enumerate(rule_ids)}
    rules = []
    for rid in rule_ids:
        info = RULE_INFO[rid]
        rules.append({
            "id": rid,
            "name": "".join(p.capitalize() for p in rid.replace(".", "-").split("-")),
            "shortDescription": {"text": info.title},
            "fullDescription": {"text": info.reason},
            "help": {"text": "%s See %s in the pq-ready skill." % (info.fix, info.ref)},
            "helpUri": INFO_URI,
            "defaultConfiguration": {"level": SARIF_LEVEL.get(info.tier, "note")},
            "properties": {
                "tags": ["security", "cryptography", "post-quantum", info.category],
                "security-severity": SECURITY_SEVERITY.get(info.tier, "2.0"),
            },
        })
    results = []
    for f in findings:
        msg = "%s. %s" % (f.title, f.reason)
        if f.detail:
            msg += " Detail: %s." % f.detail
        r = {
            "ruleId": f.rule_id,
            "ruleIndex": index[f.rule_id],
            "level": SARIF_LEVEL[f.tier],
            "message": {"text": msg},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.path, "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": max(1, f.line)},
                }
            }],
            "partialFingerprints": {"pqReady/v1": f.fingerprint},
            "suppressions": ([{"kind": "inSource", "status": "accepted", "justification": f.suppressed}]
                             if f.suppressed else []),
            "properties": {"tier": f.tier, "algorithm": f.algorithm, "category": f.category, "context": f.context},
        }
        if report.baseline_used:
            r["baselineState"] = "unchanged" if f.baseline_state == "unchanged" else "new"
        results.append(r)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "pq-ready", "version": report.version, "informationUri": INFO_URI, "rules": rules}},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2) + "\n"


# --------------------------------------------------------------- CycloneDX CBOM
PRIMITIVE = {"key-transport": "pke", "key-agreement": "key-agree", "signature": "signature",
             "key-generation": "unknown", "legacy-cipher": "block-cipher", "pq-present": "kem", "obsolete-pq": "kem"}
FUNCTIONS = {"key-transport": ["encrypt", "decrypt"], "key-agreement": ["keyderive"], "signature": ["sign", "verify"],
             "key-generation": ["keygen"], "legacy-cipher": ["encrypt", "decrypt"], "pq-present": ["other"],
             "obsolete-pq": ["encapsulate", "decapsulate"]}
PQ_LEVEL = {"ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5, "ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5,
            "X25519MLKEM768": 3, "SecP256r1MLKEM768": 3, "SecP384r1MLKEM1024": 5}


def _algorithm_props(f: Finding) -> Dict[str, object]:
    prim = PRIMITIVE.get(f.category, "unknown")
    funcs = FUNCTIONS.get(f.category, ["other"])
    alg = f.algorithm
    if f.category == "legacy-cipher" and alg.upper() in ("RC4", "ARC4"):
        prim = "stream-cipher"
    if f.category == "pq-present":
        if "DSA" in alg:
            prim, funcs = "signature", ["sign", "verify"]
        else:
            prim, funcs = "kem", ["encapsulate", "decapsulate"]
    props: Dict[str, object] = {
        "primitive": prim,
        "executionEnvironment": "unknown",
        "implementationPlatform": "unknown",
        "cryptoFunctions": funcs,
    }
    if alg.endswith("ECB"):
        props["mode"] = "ecb"
    if f.category in ("key-transport", "key-agreement", "signature", "key-generation"):
        props["nistQuantumSecurityLevel"] = 0
    if alg in PQ_LEVEL:
        props["nistQuantumSecurityLevel"] = PQ_LEVEL[alg]
    pm = alg.rsplit("-", 1)
    if f.category == "pq-present" and len(pm) == 2 and pm[1].isdigit():
        props["parameterSetIdentifier"] = pm[1]
    return props


def to_cbom(report: Report, project_name: str) -> str:
    components: List[Dict[str, object]] = []
    groups: "OrderedDict[Tuple[str, str], List[Finding]]" = OrderedDict()
    for f in report.findings:
        if f.category == "tls-config" or f.algorithm == "TLS":
            key = ("protocol", "ssh" if f.rule_id.startswith("ssh.") else "tls")
        elif f.category == "runtime":
            continue  # represented through facts below
        else:
            key = (f.algorithm or "unknown", f.category)
        groups.setdefault(key, []).append(f)
    for (name, cat), fs in groups.items():
        occ = [{"location": f.path, "line": f.line, "additionalContext": "%s: %s" % (f.rule_id, f.title)} for f in fs]
        if name == "protocol":
            components.append({
                "type": "cryptographic-asset",
                "bom-ref": "crypto/protocol/%s" % cat,
                "name": cat.upper(),
                "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": cat}},
                "evidence": {"occurrences": occ},
            })
            continue
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": "crypto/algorithm/%s/%s" % (name, cat),
            "name": name,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": _algorithm_props(fs[0])},
            "evidence": {"occurrences": occ},
        })
    for i, fact in enumerate(report.facts):
        ctype = {"image": "container", "runtime": "platform", "tls-library": "library"}.get(fact.kind, "library")
        props = [{"name": "pq-ready:source", "value": "%s:%d" % (fact.path, fact.line)}]
        if fact.hybrid_tls != "n/a":
            props.append({"name": "pq-ready:hybrid-tls", "value": fact.hybrid_tls})
        if fact.note:
            props.append({"name": "pq-ready:note", "value": fact.note})
        components.append({"type": ctype, "bom-ref": "fact/%d" % i, "name": fact.name, "version": fact.version,
                           "properties": props})
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:%s" % uuid.uuid4(),
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "tools": {"components": [{"type": "application", "name": "pq-ready", "version": report.version}]},
            "component": {"type": "application", "bom-ref": "project", "name": project_name},
        },
        "components": components,
    }
    return json.dumps(doc, indent=2) + "\n"
