"""Command line for the Wi-Fi recon & camera security audit toolkit.

    python -m wifirecon discover [--subnet CIDR] [--passive] [--json] [-o FILE]

Later phases (fingerprint, cameras, rssi, audit) attach as their own subcommands
as they are built; see the roadmap in README.md.
"""

import argparse
import sys

from . import __version__, consent, net, report
from .discovery import discover
from . import fingerprint


def _cmd_discover(args):
    scope = args.subnet or net.local_subnet()
    if not scope:
        sys.exit("Could not detect a local subnet; pass one with --subnet.")
    try:
        consent.ensure_authorized(scope, assume_yes=args.yes)
    except PermissionError as exc:
        sys.exit(str(exc))

    hosts, method = discover(scope, active=not args.passive, timeout=args.timeout)
    if not args.no_resolve:
        report.resolve_hostnames(hosts)

    text = (report.to_json if args.json else report.to_markdown)(
        hosts, scope=scope, method=method)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"Wrote {len(hosts)} hosts to {args.output} (via {method}).")
    else:
        print(text)


def _cmd_fingerprint(args):
    scope = args.subnet or net.local_subnet()
    if not scope:
        sys.exit("Could not detect a local subnet; pass one with --subnet.")
    try:
        consent.ensure_authorized(scope, assume_yes=args.yes)
    except PermissionError as exc:
        sys.exit(str(exc))

    hosts, method = discover(scope, active=not args.passive, timeout=args.timeout)
    hosts, fp_note = fingerprint.enrich(hosts, timeout=args.mdns_timeout, scope=scope)
    if not args.no_resolve:
        report.resolve_hostnames(hosts)

    method = f"{method}; {fp_note}"
    text = (report.to_json if args.json else report.to_markdown)(
        hosts, scope=scope, method=method)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"Wrote {len(hosts)} hosts to {args.output}.")
    else:
        print(text)


def build_parser():
    p = argparse.ArgumentParser(prog="wifirecon",
                                description="Audit a Wi-Fi network you own or are "
                                            "authorized to assess.")
    p.add_argument("--version", action="version",
                   version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    d = sub.add_parser("discover", help="Phase 1: find hosts on the local subnet")
    d.add_argument("--subnet", help="CIDR to scan (default: auto-detected /24)")
    d.add_argument("--passive", action="store_true",
                   help="read the ARP table only; send no packets")
    d.add_argument("--timeout", type=float, default=2.0,
                   help="ARP sweep timeout in seconds (default: 2)")
    d.add_argument("--no-resolve", action="store_true",
                   help="skip reverse-DNS hostname lookups")
    d.add_argument("--json", action="store_true", help="output JSON, not Markdown")
    d.add_argument("-o", "--output", help="write to a file instead of stdout")
    d.add_argument("-y", "--yes", action="store_true",
                   help="record authorization without prompting (own networks)")
    d.set_defaults(func=_cmd_discover)

    f = sub.add_parser("fingerprint",
                       help="Phase 2: discover, then identify device types via "
                            "SSDP/UPnP and mDNS")
    f.add_argument("--subnet", help="CIDR to scan (default: auto-detected /24)")
    f.add_argument("--passive", action="store_true",
                   help="read the ARP table only for discovery; send no ARP")
    f.add_argument("--timeout", type=float, default=2.0,
                   help="ARP sweep timeout in seconds (default: 2)")
    f.add_argument("--mdns-timeout", type=float, default=3.0,
                   help="SSDP/mDNS listen window in seconds (default: 3)")
    f.add_argument("--no-resolve", action="store_true",
                   help="skip reverse-DNS hostname lookups")
    f.add_argument("--json", action="store_true", help="output JSON, not Markdown")
    f.add_argument("-o", "--output", help="write to a file instead of stdout")
    f.add_argument("-y", "--yes", action="store_true",
                   help="record authorization without prompting (own networks)")
    f.set_defaults(func=_cmd_fingerprint)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
