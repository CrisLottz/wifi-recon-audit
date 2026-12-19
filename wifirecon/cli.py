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
from . import identify
from . import cameras
from . import yoosee
from . import audit as audit_mod
from . import rssi
from . import egress as egress_mod
from . import watch as watch_mod
from . import assessment
from . import harden as harden_mod
from . import webgui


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


_VERDICT_LINE = {
    "open-no-auth": "CRITICAL - stream reachable with NO credentials",
    "open-default-cred": "HIGH - stream reachable with a factory default password",
    "auth-required": "OK - every path demanded credentials (defaults rejected)",
    "method-rejected": ("OK-ish - camera rejects standard RTSP methods (405); not "
                        "openly accessible via standard RTSP. Video likely rides a "
                        "proprietary/cloud path - audit that exposure separately"),
    "not-found": "no known RTSP path answered",
    "other": "unexpected RTSP responses; inspect manually",
    "no-response": "no RTSP response (camera off, firewalled, or not RTSP)",
}


def _cmd_audit(args):
    scope = yoosee.scope_for(args.target)
    try:
        consent.ensure_authorized(scope, assume_yes=args.yes)
    except PermissionError as exc:
        sys.exit(str(exc))

    paths = args.paths.split(",") if args.paths else audit_mod.DEFAULT_PATHS
    creds = None
    if args.user is not None or args.password is not None:
        # a known credential (owned camera) tried first, then the defaults
        creds = [(args.user or "admin", args.password or "")] + \
            list(audit_mod.DEFAULT_CREDS)
    results, verdict = audit_mod.audit_camera(
        args.target, args.port, paths=paths, timeout=args.timeout,
        creds=creds or audit_mod.DEFAULT_CREDS)

    if args.json:
        import json
        print(json.dumps({"target": args.target, "port": args.port,
                          "verdict": verdict, "paths": results}, indent=2))
        return
    print(f"RTSP audit of {args.target}:{args.port}")
    print(f"Verdict: {_VERDICT_LINE.get(verdict, verdict)}\n")
    for r in results:
        detail = f" ({r['detail']})" if r["detail"] else ""
        print(f"  {r['path']:<18} {r['outcome']}{detail}")

    if args.grab:
        open_r = next((r for r in results if r.get("stream_url")), None)
        if not open_r:
            print("\n--grab: no open stream to capture (nothing was reachable).")
            return
        out = audit_mod.proof_path(args.target)
        try:
            ok = audit_mod.grab_frame(open_r["stream_url"], out, timeout=args.timeout)
        except audit_mod.GrabUnavailable as exc:
            sys.exit(f"\n--grab: {exc}")
        print(f"\n--grab: proof frame saved to {out}" if ok
              else "\n--grab: stream opened but no frame could be read.")


def _cmd_identify(args):
    print(f"Querying {args.target} over mDNS (interface-bound) for "
          f"{args.timeout:.0f}s...")
    info, note = fingerprint.device_info_for(args.target, timeout=args.timeout)
    if note:
        print(note)
        return
    if not info:
        print(f"{args.target}: no mDNS answer. The device may be asleep/locked, "
              "mDNS may be blocked (firewall / AP isolation), or it is not "
              "advertising. Apple devices answer best when unlocked.")
        return
    model = info.get("model", "")
    name = identify.model_label(model) or "(model not announced)"
    print(f"{args.target}: {name}" + (f"  [{model}]" if model else ""))
    if info.get("names"):
        print("  names: " + ", ".join(sorted(info["names"])))
    if info.get("services"):
        print("  services: " + ", ".join(sorted(info["services"])))


def _cmd_rssi(args):
    scope = net.local_subnet() or "local-wifi"
    try:
        consent.ensure_authorized(scope, assume_yes=args.yes)
    except PermissionError as exc:
        sys.exit(str(exc))

    print(f"Tracking {args.target_mac} for {args.seconds}s - walk around; the bar "
          f"rises as you near it. Ctrl-C to stop.\n")

    def on_sample(raw, smooth):
        bar = rssi.dbm_bar(smooth)
        sys.stdout.write(f"\r{bar} {smooth:6.1f} dBm  "
                         f"{rssi.dbm_quality(smooth):<26}")
        sys.stdout.flush()

    try:
        state = rssi.monitor(args.target_mac, iface=args.iface,
                             seconds=args.seconds, on_sample=on_sample)
    except rssi.MonitorUnavailable as exc:
        sys.exit(f"\n{exc}")
    except KeyboardInterrupt:
        state = None
    print()
    if not state or state["count"] == 0:
        print(f"No frames seen from {args.target_mac}. It may be idle, on another "
              f"band/channel than the adapter, or out of range.")
    else:
        print(f"{state['count']} frames; last {state['last']} dBm, "
              f"smoothed {state['ema']:.1f} dBm.")


def _cmd_egress(args):
    scope = yoosee.scope_for(args.target)
    try:
        consent.ensure_authorized(scope, assume_yes=args.yes)
    except PermissionError as exc:
        sys.exit(str(exc))

    print(f"Watching traffic to/from {args.target} for {args.seconds}s "
          "(Ctrl-C to stop early)...")
    try:
        rows = egress_mod.observe(args.target, seconds=args.seconds,
                                  iface=args.iface)
    except egress_mod.EgressUnavailable as exc:
        sys.exit(str(exc))

    geo = {}
    if args.geo:
        geo = egress_mod.geolocate([r["remote"] for r in rows if r["public"]])
        if geo.get("_error"):
            print(f"(geo lookup failed: {geo['_error']})")
            geo = {}

    if args.json:
        import json
        for r in rows:
            r["geo"] = geo.get(r["remote"])
        print(json.dumps({"target": args.target, "flows": rows}, indent=2))
        return

    if not rows:
        print("\nNo traffic seen. On a switched LAN the PC can't see the camera's "
              "WAN traffic unless it is in the path (make the PC a Wi-Fi hotspot "
              "the camera joins, use a mirror port, or run this on the router).")
        return
    public = [r for r in rows if r["public"]]
    print(f"\n{len(rows)} flow(s), {len(public)} leaving the LAN:\n")
    for r in rows:
        where = "PUBLIC" if r["public"] else "lan"
        tail = ""
        if r["public"] and r["remote"] in geo:
            g = geo[r["remote"]]
            tail = f"  [{g['cc']} {g['country']} - {g['org']}]"
        print(f"  {where:<6} {r['remote']:<16}:{r['port']:<6} {r['proto']:<4} "
              f"{r['class']:<26} {r['pkts']} pkt{tail}")
    if public:
        print("\nThis camera sends data off the LAN. UDP flows to public IPs are "
              "the classic P2P/cloud path; run with --geo to see the countries.")


def _cmd_assess(args):
    scope = args.subnet or net.local_subnet()
    if not scope:
        sys.exit("Could not determine the local subnet; pass --subnet.")
    try:
        consent.ensure_authorized(scope, assume_yes=args.yes)
    except PermissionError as exc:
        sys.exit(str(exc))

    hosts, _ = discover(scope, active=True)
    hosts, _ = fingerprint.enrich(hosts, timeout=3.0, scope=scope)
    hosts, _ = cameras.hunt(hosts, scope=scope)
    findings, summary = assessment.assess(hosts)

    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(assessment.to_markdown(scope, hosts, findings, summary))
        print(f"Markdown report: {args.md}")
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(assessment.to_html(scope, hosts, findings, summary))
        print(f"HTML report: {args.html}")

    bs = summary["by_severity"]
    print(f"\n{summary['cameras']} camera(s), {summary['findings']} finding(s): "
          + ", ".join(f"{s} {bs.get(s, 0)}" for s in assessment.SEVERITY_ORDER))
    if not args.md and not args.html:
        for f in findings:
            print(f"  [{f['severity'].upper():<8}] {f['ip']:<15} {f['title']}")


def _cmd_harden(args):
    scope = args.subnet or net.local_subnet()
    if not scope:
        sys.exit("Could not determine the local subnet; pass --subnet.")
    try:
        consent.ensure_authorized(scope, assume_yes=args.yes)
    except PermissionError as exc:
        sys.exit(str(exc))

    hosts, _ = discover(scope, active=True)
    hosts, _ = fingerprint.enrich(hosts, timeout=3.0, scope=scope)
    hosts, _ = cameras.hunt(hosts, scope=scope)
    findings, summary = assessment.assess(hosts)
    items = harden_mod.action_plan(findings)
    md = harden_mod.to_markdown(scope, items, summary)
    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(md)
        print(f"Hardening plan: {args.md}")
    else:
        print(md)


def _cmd_watch(args):
    scope = args.subnet or net.local_subnet()
    if not scope:
        sys.exit("Could not determine the local subnet; pass --subnet.")
    try:
        consent.ensure_authorized(scope, assume_yes=args.yes)
    except PermissionError as exc:
        sys.exit(str(exc))
    where = "once" if args.count == 1 else (
        f"{args.count} rounds" if args.count else "forever")
    print(f"Watching {scope} every {args.interval}s ({where}); Ctrl-C to stop.")
    try:
        watch_mod.watch(scope, interval=args.interval, count=args.count,
                        state_path=args.state)
    except KeyboardInterrupt:
        print("\nstopped.")


def _cmd_gui(args):
    webgui.serve(port=args.port, open_browser=not args.no_browser)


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

    a = sub.add_parser("audit",
                       help="Phase 5: test one camera for open / default-credential "
                            "RTSP access (owned cameras only)")
    a.add_argument("--target", required=True,
                   help="IP of the camera to audit")
    a.add_argument("--port", type=int, default=554, help="RTSP port (default: 554)")
    a.add_argument("--paths",
                   help="comma-separated RTSP paths to try (default: a built-in set)")
    a.add_argument("--timeout", type=float, default=3.0,
                   help="per-request timeout in seconds (default: 3)")
    a.add_argument("--user",
                   help="camera username to try first (owned camera; e.g. admin)")
    a.add_argument("--pass", dest="password",
                   help="camera password to try first (owned camera)")
    a.add_argument("--grab", action="store_true",
                   help="if a path is open, save ONE proof frame to reports/ "
                        "(needs OpenCV; owned cameras only)")
    a.add_argument("--json", action="store_true", help="output JSON, not text")
    a.add_argument("-y", "--yes", action="store_true",
                   help="record authorization without prompting (own networks)")
    a.set_defaults(func=_cmd_audit)

    idp = sub.add_parser("identify",
                         help="ask one host over mDNS what it is (e.g. iPhone 14 "
                              "Pro); interface-bound, works with a randomized MAC")
    idp.add_argument("--target", "-t", required=True,
                     help="IP of the device to identify")
    idp.add_argument("--timeout", type=float, default=3.0,
                     help="how long to wait for an mDNS answer (default: 3)")
    idp.set_defaults(func=_cmd_identify)

    rs = sub.add_parser("rssi",
                        help="Phase 4: live signal meter to locate a device (MAC) "
                             "by walking around (needs monitor mode)")
    rs.add_argument("--target-mac", required=True,
                    help="MAC of the device to home in on")
    rs.add_argument("--iface",
                    help="monitor-mode interface to sniff on (default: scapy's)")
    rs.add_argument("--seconds", type=float, default=60.0,
                    help="how long to track, in seconds (default: 60)")
    rs.add_argument("-y", "--yes", action="store_true",
                    help="record authorization without prompting (own networks)")
    rs.set_defaults(func=_cmd_rssi)

    eg = sub.add_parser("egress",
                        help="Phase 6: watch where a camera sends data and whether "
                             "it is encrypted (owned networks only)")
    eg.add_argument("--target", required=True, help="camera IP to watch")
    eg.add_argument("--seconds", type=int, default=20,
                    help="capture duration in seconds (default: 20)")
    eg.add_argument("--iface", help="capture interface (default: scapy's default)")
    eg.add_argument("--geo", action="store_true",
                    help="look up country/org of public IPs via ip-api.com "
                         "(opt-in; sends only the camera's cloud IPs)")
    eg.add_argument("--json", action="store_true", help="output JSON, not text")
    eg.add_argument("-y", "--yes", action="store_true",
                    help="record authorization without prompting (own networks)")
    eg.set_defaults(func=_cmd_egress)

    ass = sub.add_parser("assess",
                         help="full scan + a consolidated security report with "
                              "severity and fixes (Markdown/HTML)")
    ass.add_argument("--subnet", help="CIDR to assess (default: auto-detected /24)")
    ass.add_argument("--md", help="write the Markdown report to this file")
    ass.add_argument("--html", help="write the standalone HTML report to this file")
    ass.add_argument("-y", "--yes", action="store_true",
                     help="record authorization without prompting (own networks)")
    ass.set_defaults(func=_cmd_assess)

    hd = sub.add_parser("harden",
                        help="scan + a prioritized remediation checklist "
                             "(see HARDENING.md for the full guide)")
    hd.add_argument("--subnet", help="CIDR to scan (default: auto-detected /24)")
    hd.add_argument("--md", help="write the plan to this Markdown file")
    hd.add_argument("-y", "--yes", action="store_true",
                    help="record authorization without prompting (own networks)")
    hd.set_defaults(func=_cmd_harden)

    w = sub.add_parser("watch",
                       help="rescan periodically and alert on new/gone hosts, new "
                            "ports or new cameras (owned networks only)")
    w.add_argument("--subnet", help="CIDR to watch (default: auto-detected /24)")
    w.add_argument("--interval", type=int, default=300,
                   help="seconds between rounds (default: 300)")
    w.add_argument("--count", type=int, default=0,
                   help="number of rounds, 0 = forever (default: 0)")
    w.add_argument("--state", default=watch_mod.DEFAULT_STATE,
                   help="baseline state file (default: reports/watch_state.json)")
    w.add_argument("-y", "--yes", action="store_true",
                   help="record authorization without prompting (own networks)")
    w.set_defaults(func=_cmd_watch)

    g = sub.add_parser("gui",
                       help="launch the local cyberpunk web dashboard (localhost)")
    g.add_argument("--port", type=int, default=0,
                   help="port to bind on 127.0.0.1 (default: an free one)")
    g.add_argument("--no-browser", action="store_true",
                   help="don't open the browser automatically")
    g.set_defaults(func=_cmd_gui)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
