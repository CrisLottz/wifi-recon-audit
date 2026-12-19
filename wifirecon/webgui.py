"""Local web GUI — run every phase of the toolkit from buttons.

A localhost-only HTTP server with a single-page, cyberpunk-styled console
(`gui.html`) so the whole audit can be driven without the CLI. The browser never
leaves the machine: the server binds 127.0.0.1, checks the Host header (anti
DNS-rebinding), and requires a per-launch token on the action endpoint so no other
page can drive it. Every action still passes through the authorization gate.

`run_action` is the seam between the UI and the toolkit; it returns plain dicts
(so it is unit-testable with the backends mocked), and the HTTP handler is a thin
shell around it.
"""

import base64
import http.server
import json
import os
import secrets
import threading
import urllib.parse
import webbrowser

from . import consent, net, report
from .discovery import discover
from . import fingerprint
from . import cameras
from . import yoosee
from . import audit as audit_mod
from . import rssi
from . import egress as egress_mod

_HTML_PATH = os.path.join(os.path.dirname(__file__), "gui.html")

# Working stream URLs found by a 'view' action, keyed by a random id so the camera
# password never travels back to the browser. Session-local; cleared on exit.
_VIEW_STREAMS = {}


def _hosts_payload(hosts):
    hosts = sorted(hosts, key=lambda h: report._ip_key(h.ip))
    columns = ["IP", "MAC", "Vendor", "Hostname", "Ports", "Labels"]
    rows = [[h.ip, h.mac or "", h.vendor or "", h.hostname or "",
             ", ".join(str(p) for p in h.open_ports),
             ", ".join(h.labels)] for h in hosts]
    return columns, rows


def _err(action, msg):
    return {"ok": False, "action": action, "lines": [msg]}


def run_action(action, params=None, progress=None):
    """Dispatch a GUI action to the toolkit; return a JSON-able result dict.

    Shape: {ok, action, scope?, note?, columns?, rows?, lines?, verdict?}.
    Never raises — failures come back as {ok: False, lines: [...]}.
    `progress`, if given, is called with short status strings as steps complete
    (used by the SSE endpoint); it never changes the return value."""
    params = params or {}

    def _p(msg):
        if progress:
            progress(msg)

    try:
        if action in ("discover", "fingerprint", "cameras"):
            scope = params.get("subnet") or net.local_subnet()
            if not scope:
                return _err(action, "No local subnet detected; set one explicitly.")
            consent.ensure_authorized(scope, assume_yes=True)
            _p(f"ARP sweep of {scope}...")
            hosts, method = discover(scope, active=True)
            _p(f"{len(hosts)} host(s) up")
            if action in ("fingerprint", "cameras"):
                _p("fingerprinting (SSDP/mDNS)...")
                hosts, fp_note = fingerprint.enrich(hosts, timeout=3.0, scope=scope)
                method = f"{method}; {fp_note}"
            if action == "cameras":
                _p("camera hunt (ports/ONVIF/RTSP)...")
                hosts, cam_note = cameras.hunt(hosts, scope=scope)
                method = f"{method}; {cam_note}"
            _p("resolving hostnames...")
            report.resolve_hostnames(hosts)
            columns, rows = _hosts_payload(hosts)
            return {"ok": True, "action": action, "scope": scope,
                    "note": method, "columns": columns, "rows": rows}

        if action == "map":
            import ipaddress
            scope = params.get("subnet") or net.local_subnet()
            if not scope:
                return _err(action, "No local subnet detected; set one explicitly.")
            consent.ensure_authorized(scope, assume_yes=True)
            _p(f"ARP sweep of {scope}...")
            hosts, method = discover(scope, active=True)
            _p(f"{len(hosts)} host(s) up")
            _p("camera hunt (ports/ONVIF/RTSP)...")
            hosts, cam_note = cameras.hunt(hosts, scope=scope)
            _p("resolving hostnames...")
            report.resolve_hostnames(hosts)
            gw = str(ipaddress.ip_network(scope, strict=False).network_address + 1)
            nodes = []
            for h in sorted(hosts, key=lambda x: report._ip_key(x.ip)):
                cam = any("camera" in l.lower() for l in h.labels)
                role = "gateway" if h.ip == gw else ("camera" if cam else "host")
                nodes.append({"ip": h.ip, "mac": h.mac or "",
                              "vendor": h.vendor or "", "hostname": h.hostname or "",
                              "ports": list(h.open_ports), "labels": list(h.labels),
                              "role": role})
            if gw not in [n["ip"] for n in nodes]:
                nodes.insert(0, {"ip": gw, "mac": "", "vendor": "", "hostname": "",
                                 "ports": [], "labels": ["gateway (assumed)"],
                                 "role": "gateway"})
            cams = sum(1 for n in nodes if n["role"] == "camera")
            return {"ok": True, "action": action, "scope": scope, "gateway": gw,
                    "note": f"{len(nodes)} node(s), {cams} camera(s); {cam_note}",
                    "nodes": nodes}

        if action == "yoosee":
            iface_ip = params.get("iface_ip") or net.primary_ipv4()
            if not iface_ip:
                return _err(action, "No local interface detected.")
            scope = yoosee.scope_for(iface_ip)
            consent.ensure_authorized(scope, assume_yes=True)
            seconds = float(params.get("seconds", 8))
            _p(f"probing UDP 8899 + listening :10167 for {seconds:.0f}s...")
            found = yoosee.discover(iface_ip, seconds=seconds)
            columns = ["IP", "Via", "Device-ID"]
            rows = [[ip, ", ".join(v["via"]), v["device_id"]]
                    for ip, v in sorted(found.items())]
            note = f"{len(found)} Yoosee/Gwell device(s) on {scope}"
            return {"ok": True, "action": action, "scope": scope,
                    "note": note, "columns": columns, "rows": rows}

        if action == "audit":
            target = (params.get("target") or "").strip()
            if not target:
                return _err(action, "Set a target camera IP first.")
            scope = yoosee.scope_for(target)
            consent.ensure_authorized(scope, assume_yes=True)
            port = int(params.get("port", 554))
            _p(f"testing RTSP paths + default creds on {target}:{port}...")
            results, verdict = audit_mod.audit_camera(target, port)
            lines = [f"VERDICT: {verdict}"]
            for r in results:
                detail = f" ({r['detail']})" if r.get("detail") else ""
                lines.append(f"{r['path']:<18} {r['outcome']}{detail}")
            return {"ok": True, "action": action, "verdict": verdict,
                    "note": f"RTSP audit of {target}:{port}", "lines": lines}

        if action == "rssi":
            mac = (params.get("target_mac") or "").strip()
            if not mac:
                return _err(action, "Set a target MAC first.")
            scope = net.local_subnet() or "local-wifi"
            consent.ensure_authorized(scope, assume_yes=True)
            seconds = float(params.get("seconds", 8))
            _p(f"listening for frames from {mac} for {seconds:.0f}s...")
            try:
                state = rssi.monitor(mac, seconds=seconds)
            except rssi.MonitorUnavailable as exc:
                return _err(action, str(exc))
            if state["count"] == 0:
                lines = [f"No frames seen from {mac} (idle, other band, or range)."]
            else:
                lines = [f"{state['count']} frames; last {state['last']} dBm, "
                         f"smoothed {state['ema']:.1f} dBm"]
            return {"ok": True, "action": action, "note": f"RSSI {mac}",
                    "lines": lines}

        if action == "egress":
            target = (params.get("target") or "").strip()
            if not target:
                return _err(action, "Set the camera IP first.")
            scope = yoosee.scope_for(target)
            consent.ensure_authorized(scope, assume_yes=True)
            seconds = int(float(params.get("seconds", 20)))
            _p(f"capturing traffic to/from {target} for {seconds}s...")
            try:
                rows = egress_mod.observe(target, seconds=seconds)
            except egress_mod.EgressUnavailable as exc:
                return _err(action, str(exc))
            if not rows:
                return {"ok": True, "action": action,
                        "note": f"no traffic involving {target} seen",
                        "lines": ["No traffic seen - the PC may not be in the "
                                  "camera's path (make it a hotspot the camera "
                                  "joins, a mirror port, or run on the router)."]}
            pub = sum(1 for r in rows if r["public"])
            columns = ["Scope", "Remote", "Port", "Proto", "Encryption", "Pkts"]
            out_rows = [["PUBLIC" if r["public"] else "lan", r["remote"],
                         str(r["port"]), r["proto"], r["class"], str(r["pkts"])]
                        for r in rows]
            return {"ok": True, "action": action,
                    "note": f"{len(rows)} flow(s), {pub} leaving the LAN",
                    "columns": columns, "rows": out_rows}

        if action == "view":
            target = (params.get("target") or "").strip()
            if not target:
                return _err(action, "Set the camera IP first.")
            scope = yoosee.scope_for(target)
            consent.ensure_authorized(scope, assume_yes=True)
            user = (params.get("user") or "admin").strip()
            password = params.get("password") or ""
            port = int(params.get("port", 554))
            creds = [(user, password)] + list(audit_mod.DEFAULT_CREDS)
            results, verdict = audit_mod.audit_camera(target, port, creds=creds)
            open_r = next((r for r in results if r.get("stream_url")), None)
            if not open_r:
                return _err(action, f"No viewable stream (verdict: {verdict}). The "
                            "camera refuses RTSP with this credential - check the "
                            "password and that ONVIF/RTSP is enabled in the app, or "
                            "it may be P2P-only.")
            sid = secrets.token_urlsafe(9)
            _VIEW_STREAMS[sid] = open_r["stream_url"]
            return {"ok": True, "action": action, "stream_id": sid,
                    "note": f"stream open at {open_r['path']} on {target}:{port}",
                    "lines": [f"VIEW READY - {open_r['path']}"]}

        return _err(action, f"Unknown action: {action}")
    except PermissionError as exc:
        return _err(action, f"Authorization: {exc}")
    except Exception as exc:  # the GUI must never 500 on a backend hiccup
        return _err(action, f"Error: {exc}")


def _load_html(token):
    with open(_HTML_PATH, encoding="utf-8") as fh:
        return fh.read().replace("__TOKEN__", token)


class _Handler(http.server.BaseHTTPRequestHandler):
    token = ""

    def _host_ok(self):
        host = self.headers.get("Host", "")
        return host.startswith(("127.0.0.1", "localhost"))

    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self._host_ok():
            self.send_error(403)
            return
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            self._send(200, _load_html(self.token).encode("utf-8"),
                       "text/html; charset=utf-8")
        elif path == "/snapshot":
            self._serve_snapshot()
        elif path == "/stream":
            self._serve_stream()
        else:
            self.send_error(404)

    def _sse(self, event, data):
        try:
            self.wfile.write(f"event: {event}\ndata: {data}\n\n".encode("utf-8"))
            self.wfile.flush()
        except OSError:
            pass

    def _serve_stream(self):
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        if qs.get("t", [""])[0] != self.token:
            self.send_error(403)
            return
        action = qs.get("action", [""])[0]
        params = {}
        raw = qs.get("params", [""])[0]
        if raw:
            try:
                params = json.loads(
                    base64.urlsafe_b64decode(raw + "===").decode("utf-8"))
            except (ValueError, TypeError):
                params = {}
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        result = run_action(action, params, progress=lambda m: self._sse("step", m))
        self._sse("result", json.dumps(result))

    def _serve_snapshot(self):
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        if qs.get("t", [""])[0] != self.token:
            self.send_error(403)
            return
        url = _VIEW_STREAMS.get(qs.get("id", [""])[0])
        if not url:
            self.send_error(404)
            return
        try:
            jpg = audit_mod.snapshot(url)
        except audit_mod.GrabUnavailable:
            self.send_error(503, "OpenCV not installed")
            return
        except Exception:
            self.send_error(502)
            return
        if not jpg:
            self.send_error(503, "no frame")
            return
        self._send(200, jpg, "image/jpeg")

    def do_POST(self):
        if not self._host_ok():
            self.send_error(403)
            return
        if self.path.split("?")[0] != "/run":
            self.send_error(404)
            return
        if self.headers.get("X-Token", "") != self.token:
            self.send_error(403)
            return
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
            payload = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, TypeError):
            self.send_error(400)
            return
        result = run_action(payload.get("action", ""), payload.get("params") or {})
        self._send(200, json.dumps(result).encode("utf-8"), "application/json")

    def log_message(self, *args):
        pass  # keep the console clean


def serve(host="127.0.0.1", port=0, open_browser=True):
    """Start the localhost GUI server and (optionally) open the browser."""
    token = secrets.token_urlsafe(16)
    handler = type("_BoundHandler", (_Handler,), {"token": token})
    httpd = http.server.ThreadingHTTPServer((host, port), handler)
    actual = httpd.server_address[1]
    url = f"http://{host}:{actual}/"
    print(f"wifirecon GUI running at {url}  (localhost only, Ctrl-C to stop)")
    if open_browser:
        threading.Thread(target=lambda: webbrowser.open(url), daemon=True).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nGUI stopped.")
    finally:
        httpd.server_close()
