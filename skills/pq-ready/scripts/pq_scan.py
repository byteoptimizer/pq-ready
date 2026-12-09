#!/usr/bin/env python3
"""Read-only post-quantum readiness scanner.

Finds classical public-key cryptography (RSA, ECDH, X25519, ECDSA, EdDSA, DH),
legacy ciphers, TLS settings that block hybrid key exchange, and runtime or
library versions that decide whether X25519MLKEM768 is on. Python standard
library only. It never writes inside the scanned tree and makes no network
connections.

Examples:
  python3 pq_scan.py .
  python3 pq_scan.py . --format json --output /tmp/pq.json
  python3 pq_scan.py . --format sarif --output pq.sarif --baseline .pq-baseline.json --fail-on high
  python3 pq_scan.py . --write-baseline .pq-baseline.json
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pqready import engine, output  # noqa: E402
from pqready.model import RULE_INFO  # noqa: E402


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="pq_scan.py", description="Post-quantum readiness scanner (read-only).")
    p.add_argument("path", nargs="?", default=".", help="directory or file to scan (default: .)")
    p.add_argument("-f", "--format", choices=("text", "json", "sarif", "cbom"), default="text")
    p.add_argument("-o", "--output", help="write the report to this file instead of stdout")
    p.add_argument("--baseline", help="baseline file from --write-baseline (or a JSON report); only new findings count for --fail-on")
    p.add_argument("--write-baseline", metavar="FILE", help="write the current findings as the accepted baseline")
    p.add_argument("--fail-on", choices=("high", "medium", "low", "never"), default="never",
                   help="exit 1 when a new, unsuppressed finding at this tier or above exists (default: never)")
    p.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip paths matching this glob (repeatable)")
    p.add_argument("--include-vendored", action="store_true", help="also scan node_modules, vendor, build output and similar")
    p.add_argument("--snippets", action="store_true",
                   help="include the source line of each finding in text and JSON output, with quoted strings and likely secrets hidden (best effort: do not share outside your team)")
    p.add_argument("--show-info", action="store_true", help="list info findings one by one in text output")
    p.add_argument("--list-rules", action="store_true", help="print the rule catalog and exit")
    args = p.parse_args(argv)

    if args.list_rules:
        for rid in sorted(RULE_INFO):
            r = RULE_INFO[rid]
            print("%-28s %-6s %-14s %s" % (rid, r.tier, r.category, r.title))
        return 0
    if not os.path.exists(args.path):
        print("pq_scan: path not found: %s" % args.path, file=sys.stderr)
        return 2
    baseline = None
    if args.baseline:
        try:
            baseline = engine.load_baseline(args.baseline)
        except (OSError, ValueError) as exc:
            print("pq_scan: cannot read baseline %s: %s" % (args.baseline, exc), file=sys.stderr)
            return 2
    report = engine.scan(args.path, engine.Options(excludes=args.exclude, include_vendored=args.include_vendored,
                                                snippets=args.snippets), baseline)
    name = os.path.basename(os.path.abspath(args.path)) or "project"
    if args.format == "json":
        text = output.to_json(report)
    elif args.format == "sarif":
        text = output.to_sarif(report)
    elif args.format == "cbom":
        text = output.to_cbom(report, name)
    else:
        text = output.to_text(report, show_info=args.show_info)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    if args.write_baseline:
        with open(args.write_baseline, "w", encoding="utf-8") as fh:
            json.dump(engine.baseline_document(report), fh, indent=2)
            fh.write("\n")
    bad = engine.failing(report, args.fail_on)
    if bad:
        print("pq_scan: %d new finding(s) at or above '%s'." % (len(bad), args.fail_on), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
