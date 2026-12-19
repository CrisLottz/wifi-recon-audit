"""Phase 3 — camera hunting.

Cheap residential cameras rarely announce themselves over SSDP/mDNS (Phase 2);
they give themselves away by the ports they open. This phase does three things,
both on hosts already discovered and in scope:

* a TCP connect scan of the ports that stream video or manage cameras/DVRs
  (RTSP, ONVIF/HTTP, and vendor-specific DVR ports). A plain connect() needs no
  privileges and no Npcap.
* an ONVIF WS-Discovery probe (SOAP over UDP multicast to 239.255.255.250:3702):
  ONVIF cameras answer with the URL of their device service, which both confirms
  a camera and reveals its management address.
* an RTSP OPTIONS fingerprint on any host with RTSP open: a vendor-specific
  method in the Allow header (e.g. Yoosee/Gwell's USER_CMD_SET) names the
  firmware family and flags cameras that stay silent to ONVIF and SSDP/mDNS.

Each host gets its open camera-ports recorded, a camera-likelihood score from
the signals, a `camera?` / `camera (likely)` label, and a vendor guess when a
vendor-specific port or ONVIF reply gives one away.

This phase only *identifies* cameras. It does not log in, pull a stream, or test
credentials — that is Phase 5, and only ever against cameras you own.
"""

import re
import socket
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

# port -> (what it is, camera-likelihood weight). Weights score how strongly the
# port implies a camera/DVR, so a lone :80 does not get flagged as a camera.
CAMERA_PORTS = {
    554:   ("RTSP (video stream)", 3),
    8554:  ("RTSP (alt)", 3),
    37777: ("Dahua DVR/NVR (private SDK)", 4),
    34567: ("Xiongmai/XMeye DVR (NetSurveillance)", 4),
    8000:  ("Hikvision SDK / HTTP", 2),
    8899:  ("ONVIF/HTTP (common on cheap cams)", 2),
    2020:  ("ONVIF (some devices)", 2),
    5000:  ("V380 / UPnP (weak signal)", 1),
    81:    ("HTTP mgmt (alt)", 1),
    8080:  ("HTTP mgmt (alt)", 1),
    80:    ("HTTP mgmt", 0),
}

PORT_VENDOR = {
    37777: "Dahua",
    34567: "Xiongmai (XMeye)",
    8000:  "Hikvision",
}

# score at/above this on the weighted port signals => "camera (likely)"
LIKELY_THRESHOLD = 3

# RTSP ports worth fingerprinting for a vendor-specific Allow header.
RTSP_PORTS = (554, 8554)

# Non-standard RTSP methods that betray a firmware family. Yoosee/Gwell cameras
# (Shenzhen Bilian OEM, sold under countless no-name brands) advertise
# USER_CMD_SET — their audio/control backchannel — in the OPTIONS Allow header,
# and they do it even when they answer "405 Method Not Allowed" to an
# unauthenticated request. That makes them identifiable without credentials, the
# vendor app, or an ONVIF/SSDP reply they never send.
RTSP_METHOD_FAMILY = {
    "USER_CMD_SET": "Yoosee/Gwell family",
}

# a vendor-specific RTSP method is a strong, on-its-own camera signal
RTSP_FAMILY_WEIGHT = 5


def check_port(ip, port, timeout=1.0):
    """True if a TCP connect to ip:port succeeds. No privileges needed."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            return s.connect_ex((ip, port)) == 0
        except OSError:
            return False


def scan_ports(ip, ports=None, *, timeout=1.0, workers=20):
    """Return the sorted list of open camera-ports on one host."""
    ports = list(ports or CAMERA_PORTS)
    open_ports = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = pool.map(lambda p: (p, check_port(ip, p, timeout)), ports)
        open_ports = [p for p, ok in results if ok]
    return sorted(open_ports)


_XADDR = re.compile(r"https?://(\d{1,3}(?:\.\d{1,3}){3})[:/]")


def ws_discovery(timeout=3.0):
    """ONVIF WS-Discovery Probe over UDP multicast; return {ip: [service_urls]}.

    Standard-library only. Cameras that speak ONVIF reply with their device
    service URL(s), which both confirms the camera and gives its mgmt address."""
    probe = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
        'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
        'xmlns:dn="http://www.onvif.org/ver10/network/wsdl">'
        '<e:Header>'
        f'<w:MessageID>uuid:{uuid.uuid4()}</w:MessageID>'
        '<w:To e:mustUnderstand="true">'
        'urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>'
        '<w:Action e:mustUnderstand="true">'
        'http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>'
        '</e:Header>'
        '<e:Body><d:Probe>'
        '<d:Types>dn:NetworkVideoTransmitter</d:Types>'
        '</d:Probe></e:Body></e:Envelope>'
    ).encode()

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    s.settimeout(timeout)
    found = {}
    try:
        s.sendto(probe, ("239.255.255.250", 3702))
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                data, addr = s.recvfrom(65507)
            except (socket.timeout, OSError):
                break
            text = data.decode("utf-8", "replace")
            urls = sorted(set(m.group(0).rstrip(":/")
                              for m in re.finditer(r"https?://[^\s<>\"]+", text)))
            found.setdefault(addr[0], [])
            for u in urls:
                if u not in found[addr[0]]:
                    found[addr[0]].append(u)
    finally:
        s.close()
    return found


_ALLOW_RE = re.compile(r"^Allow:\s*(.+)$", re.IGNORECASE | re.MULTILINE)


def parse_allow(response_text):
    """Return the RTSP methods from an `Allow:` header as an upper-cased set.

    Tolerant of the sloppy headers these cameras emit (missing spaces after
    commas, a trailing CR); returns an empty set when there is no Allow header."""
    m = _ALLOW_RE.search(response_text)
    if not m:
        return set()
    return {tok.strip().upper() for tok in m.group(1).split(",") if tok.strip()}


def rtsp_family(methods):
    """Map a set of RTSP methods to a firmware family, or '' if none matches."""
    for method, family in RTSP_METHOD_FAMILY.items():
        if method in methods:
            return family
    return ""


def rtsp_options(ip, port, timeout=2.0):
    """Send one unauthenticated RTSP OPTIONS and return the advertised methods.

    The Allow header is present even on a 405 response, and that header is what
    carries the fingerprint — so this needs no credentials, pulls no stream and
    saves nothing. Returns an empty set on any connection/parse failure."""
    req = (f"OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r\n"
           f"CSeq: 1\r\nUser-Agent: wifirecon\r\n\r\n").encode()
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(req)
            data = s.recv(2048)
    except OSError:
        return set()
    return parse_allow(data.decode("latin-1", "replace"))


def _classify(open_ports, onvif=False):
    """Return (score, vendor) for a set of open ports (+ an ONVIF reply)."""
    score = sum(CAMERA_PORTS.get(p, ("", 0))[1] for p in open_ports)
    if onvif:
        score += 5
    vendor = ""
    for p in open_ports:
        if p in PORT_VENDOR:
            vendor = PORT_VENDOR[p]
            break
    return score, vendor


def hunt(hosts, *, timeout=1.0, workers=20, onvif_timeout=3.0, scope=None,
         rtsp=True, rtsp_timeout=2.0):
    """Scan hosts for camera ports and run ONVIF discovery; annotate in place.
    Returns (hosts, note). `scope` lets ONVIF add new in-scope IPs it reveals.

    When `rtsp` is set, hosts with an RTSP port open also get an OPTIONS
    fingerprint: a vendor-specific Allow-header method (e.g. Yoosee/Gwell's
    USER_CMD_SET) names the family and, on its own, marks the host a camera."""
    from .discovery import Host
    import ipaddress

    by_ip = {h.ip: h for h in hosts}
    net = ipaddress.ip_network(scope, strict=False) if scope else None

    onvif = ws_discovery(timeout=onvif_timeout)

    def _host_for(ip):
        if net is not None:
            try:
                if ipaddress.ip_address(ip) not in net:
                    return None
            except ValueError:
                return None
        h = by_ip.get(ip)
        if h is None:
            h = Host(ip=ip, mac="", source="onvif")
            by_ip[ip] = h
            hosts.append(h)
        return h

    # ONVIF replies may reveal cameras that were silent to ARP; add them.
    for ip in onvif:
        _host_for(ip)

    cam_count = 0
    fp_count = 0
    for host in list(hosts):
        host.open_ports = scan_ports(host.ip, timeout=timeout, workers=workers)
        is_onvif = host.ip in onvif
        score, vendor = _classify(host.open_ports, onvif=is_onvif)

        family = ""
        if rtsp:
            rtsp_open = [p for p in host.open_ports if p in RTSP_PORTS]
            if rtsp_open:
                methods = rtsp_options(host.ip, rtsp_open[0], timeout=rtsp_timeout)
                family = rtsp_family(methods)

        if is_onvif and "ONVIF camera" not in host.labels:
            host.labels.append("ONVIF camera")
        if vendor:
            tag = f"IP camera ({vendor})"
            if tag not in host.labels:
                host.labels.append(tag)
        if family:
            tag = f"IP camera ({family})"
            if tag not in host.labels:
                host.labels.append(tag)
            score += RTSP_FAMILY_WEIGHT
            fp_count += 1

        if score >= LIKELY_THRESHOLD:
            label = "camera (likely)"
            cam_count += 1
        elif score > 0:
            label = "camera?"
        else:
            label = ""
        if label and label not in host.labels:
            host.labels.append(label)

    note = (f"port scan: {len(hosts)} hosts; ONVIF: {len(onvif)} responders; "
            f"RTSP fingerprint: {fp_count} family match(es); "
            f"{cam_count} likely camera(s)")
    return hosts, note
