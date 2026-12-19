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
from . import cameras
from . import yoosee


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


def _cmd_cameras(args):
    scope = args.subnet or net.local_subnet()
    if not scope:
        sys.exit("Could not detect a local subnet; pass one with --subnet.")
    try:
        consent.ensure_authorized(scope, assume_yes=args.yes)
    except PermissionError as exc:
        sys.exit(str(exc))

    hosts, method = discover(scope, active=not args.passive, timeout=args.timeout)
    if args.fingerprint:
        hosts, fp_note = fingerprint.enrich(hosts, timeout=args.mdns_timeout,
                                            scope=scope)
        method = f"{method}; {fp_note}"
    hosts, cam_note = cameras.hunt(hosts, timeout=args.port_timeout,
                                   workers=args.workers,
                                   onvif_timeout=args.onvif_timeout, scope=scope,
                                   rtsp=not args.no_rtsp,
                                   rtsp_timeout=args.rtsp_timeout)
    method = f"{method}; {cam_note}"
    if not args.no_resolve:
        report.resolve_hostnames(hosts)

    text = (report.to_json if args.json else report.to_markdown)(
        hosts, scope=scope, method=method)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"Wrote {len(hosts)} hosts to {args.output}. {cam_note}")
    else:
        print(text)


def _cmd_yoosee(args):
    iface_ip = args.iface_ip or net.primary_ipv4()
    if not iface_ip:
        sys.exit("Could not detect a local interface; pass one with --iface-ip.")
    scope = yoosee.scope_for(iface_ip)
    try:
        consent.ensure_authorized(scope, assume_yes=args.yes)
    except PermissionError as exc:
        sys.exit(str(exc))

    found = yoosee.discover(iface_ip, bcast=args.bcast, seconds=args.seconds,
                            do_active=not args.passive, do_passive=not args.active)

    if args.json:
        import json
        print(json.dumps({"scope": scope, "iface_ip": iface_ip,
                          "cameras": found}, indent=2))
        return
    if not found:
        print(f"No Yoosee/Gwell cameras answered on {scope} "
              f"(probe {yoosee.PROBE_PORT} / beacon {yoosee.BEACON_PORT}).")
        return
    print(f"Yoosee/Gwell cameras on {scope}:")
    for ip in sorted(found, key=lambda s: tuple(int(p) for p in s.split("."))):
        info = found[ip]
        via = ", ".join(info["via"])
        dev = f"  device-id {info['device_id']}" if info["device_id"] else ""
        print(f"  {ip}  (via {via}){dev}")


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

    c = sub.add_parser("cameras",
                       help="Phase 3: find cameras by their ports and ONVIF reply")
    c.add_argument("--subnet", help="CIDR to scan (default: auto-detected /24)")
    c.add_argument("--passive", action="store_true",
                   help="read the ARP table only for discovery; send no ARP")
    c.add_argument("--timeout", type=float, default=2.0,
                   help="ARP sweep timeout in seconds (default: 2)")
    c.add_argument("--port-timeout", type=float, default=1.0,
                   help="TCP connect timeout per port in seconds (default: 1)")
    c.add_argument("--onvif-timeout", type=float, default=3.0,
                   help="ONVIF WS-Discovery listen window in seconds (default: 3)")
    c.add_argument("--workers", type=int, default=20,
                   help="concurrent port probes per host (default: 20)")
    c.add_argument("--no-rtsp", action="store_true",
                   help="skip the RTSP OPTIONS fingerprint (Allow-header vendor id)")
    c.add_argument("--rtsp-timeout", type=float, default=2.0,
                   help="RTSP fingerprint connect/read timeout in seconds (default: 2)")
    c.add_argument("--fingerprint", action="store_true",
                   help="also run Phase 2 (SSDP/mDNS) for extra device hints")
    c.add_argument("--mdns-timeout", type=float, default=3.0,
                   help="SSDP/mDNS window when --fingerprint is used (default: 3)")
    c.add_argument("--no-resolve", action="store_true",
                   help="skip reverse-DNS hostname lookups")
    c.add_argument("--json", action="store_true", help="output JSON, not Markdown")
    c.add_argument("-o", "--output", help="write to a file instead of stdout")
    c.add_argument("-y", "--yes", action="store_true",
                   help="record authorization without prompting (own networks)")
    c.set_defaults(func=_cmd_cameras)

    y = sub.add_parser("yoosee",
                       help="find Yoosee/Gwell cameras without the app: UDP 8899 "
                            "probe + passive :10167 announce beacon")
    y.add_argument("--iface-ip",
                   help="local interface IP to use (default: auto-detected)")
    y.add_argument("--bcast",
                   help="subnet broadcast address (default: the iface /24 broadcast)")
    y.add_argument("--seconds", type=float, default=10.0,
                   help="listen/probe window in seconds (default: 10)")
    y.add_argument("--passive", action="store_true",
                   help="only listen for the :10167 beacon; send no probe")
    y.add_argument("--active", action="store_true",
                   help="only send the 8899 probe; skip the passive beacon listen")
    y.add_argument("--json", action="store_true", help="output JSON, not text")
    y.add_argument("-y", "--yes", action="store_true",
                   help="record authorization without prompting (own networks)")
    y.set_defaults(func=_cmd_yoosee)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
