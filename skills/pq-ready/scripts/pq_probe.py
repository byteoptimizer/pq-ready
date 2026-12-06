#!/usr/bin/env python3
"""Check what one named host negotiates today. Contacts only that host.

  tls   Sends four TLS 1.3 ClientHellos (browser-like, hybrid only, classical
        only, and a preference test) and reads the server's first reply.
        No handshake is completed and no data is sent. --starttls lets you
        check SMTP, IMAP or POP3 after the STARTTLS upgrade.
  ssh   Reads the server's key exchange offer (KEXINIT). No login, no keys.

Exit codes: 0 hybrid or post-quantum key exchange in use, 1 not in use,
2 usage error, 3 could not check.

Examples:
  python3 pq_probe.py tls example.com
  python3 pq_probe.py tls example.com --all-ips --json
  python3 pq_probe.py tls mail.example.com --port 25 --starttls smtp
  python3 pq_probe.py ssh git.example.com
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pqready import probe  # noqa: E402

DEFAULT_PORTS = {None: 443, "smtp": 25, "imap": 143, "pop3": 110}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="pq_probe.py", description=__doc__.split("\n\n")[0],
                                epilog="For an outside view of a public site, also see " + probe.ONSCANNER_PQ_CHECK)
    sub = p.add_subparsers(dest="cmd")
    t = sub.add_parser("tls", help="check the TLS key exchange group the server picks")
    t.add_argument("host")
    t.add_argument("--port", type=int)
    t.add_argument("--sni", help="server name to send (default: the host, unless it is an IP address)")
    t.add_argument("--starttls", choices=("smtp", "imap", "pop3"))
    t.add_argument("--all-ips", action="store_true", help="check every address the host resolves to")
    t.add_argument("--timeout", type=float, default=8.0)
    t.add_argument("--json", action="store_true")
    s = sub.add_parser("ssh", help="read the SSH server's key exchange offer")
    s.add_argument("host")
    s.add_argument("--port", type=int, default=22)
    s.add_argument("--timeout", type=float, default=8.0)
    s.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    if not args.cmd:
        p.print_help()
        return 2

    if args.cmd == "ssh":
        r = probe.check_ssh(args.host, args.port, args.timeout)
        if args.json:
            print(json.dumps(r.to_dict(), indent=2))
        else:
            print("SSH %s:%d" % (r.host, r.port))
            if r.error:
                print("  could not check: %s" % r.error)
            else:
                print("  verdict: %s" % r.verdict)
                print("  key exchange offered: %s" % ", ".join(r.kex))
                print("  host key algorithms: %s" % ", ".join(r.host_keys))
                print("  banner (informational only, not used for the verdict): %s" % r.banner)
        return 3 if r.error else (0 if r.pq_kex else 1)

    port = args.port or DEFAULT_PORTS[args.starttls]
    verdicts = probe.check_tls(args.host, port, args.sni, args.timeout, args.all_ips, args.starttls)
    if args.json:
        print(json.dumps([v.to_dict() for v in verdicts], indent=2))
    else:
        for v in verdicts:
            addr = v.results[0].address if v.results else "?"
            print("TLS %s:%d%s (address %s)" % (v.host, v.port, " after STARTTLS (%s)" % v.starttls if v.starttls else "", addr))
            print("  verdict: %s" % v.verdict)
            for n in v.notes:
                print("  " + n)
            for r in v.results:
                detail = r.group or r.alert or r.error or ""
                print("    probe %-11s %-9s %-8s %s" % (r.probe, r.status, r.version or "", detail))
        if len({v.code for v in verdicts}) > 1:
            print("Addresses disagree: some nodes behind this name are configured differently.")
    codes = {v.code for v in verdicts}
    if codes == {"in-use"}:
        return 0
    if codes - {"in-use", "unknown"}:
        return 1  # at least one address definitely lacks the hybrid
    return 3


if __name__ == "__main__":
    sys.exit(main())
