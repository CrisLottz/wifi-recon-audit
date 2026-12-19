"""Phase 6 — cloud-egress analysis (owned networks only).

The question the whole project was born for: does this camera send data to the
cloud, to where, and is it encrypted? This module answers it by *passively*
watching the traffic that involves the camera and summarizing where it goes.

Honest limitation: on a switched LAN the host only sees its own traffic plus
broadcast/multicast, so a camera's unicast to the WAN is invisible from an
ordinary PC. To capture it, put the host in the path -- make the PC a Wi-Fi
hotspot the camera joins, use a mirror/SPAN port, or run this on the router.
No ARP-spoofing/MITM is built in: it is invasive and can disrupt the camera.

Nothing here logs in or pulls a stream; it only observes and classifies.
"""

import ipaddress
import json
import urllib.request

# Ranges that never leave the LAN; anything else is a public ("abroad") endpoint.
_PRIVATE = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "0.0.0.0/8",
    "100.64.0.0/10", "255.255.255.255/32",
)]

# Ports that imply transport encryption by themselves.
_TLS_PORTS = {443, 8443, 5061, 853, 993, 995, 465}
_PLAINTEXT_PORTS = {80, 8080, 8000, 23, 21, 554, 8554}


class EgressUnavailable(RuntimeError):
    """Raised when packet capture is not available (scapy/Npcap missing)."""


def is_public(ip):
    """True if `ip` is a routable, non-private address (i.e. leaves the LAN)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not any(addr in net for net in _PRIVATE)


def classify(proto, port, payload=b""):
    """Best-effort transport-encryption verdict for one flow.

    Payload wins over port: a TLS ClientHello (record type 0x16, version 0x03xx)
    is proof of encryption; printable HTTP is proof of plaintext. Ports are only
    a hint. UDP is reported as opaque because P2P stacks (e.g. Gwell) roll their
    own framing that we cannot judge from the outside."""
    if payload[:1] == b"\x16" and payload[1:2] == b"\x03":
        return "encrypted (TLS)"
    if payload[:5] in (b"GET /", b"POST ", b"HTTP/", b"PUT /", b"HEAD "):
        return "plaintext (HTTP)"
    if proto == "UDP":
        return "UDP (proprietary/opaque)"
    if port in _TLS_PORTS:
        return "encrypted (TLS port)"
    if port in _PLAINTEXT_PORTS:
        return "plaintext (port)"
    return "unknown"


def summarize(flows):
    """Turn the {(remote, port, proto): {...}} accumulator into sorted rows.

    Public destinations first, then by bytes, so the cloud endpoints a camera
    talks to float to the top."""
    rows = []
    for (remote, port, proto), f in flows.items():
        rows.append({
            "remote": remote, "port": port, "proto": proto,
            "public": is_public(remote),
            "class": f.get("class") or classify(proto, port),
            "pkts": f.get("out", 0) + f.get("in", 0),
            "bytes": f.get("bytes", 0),
        })
    rows.sort(key=lambda r: (not r["public"], -r["bytes"]))
    return rows


def observe(target_ip, *, seconds=20, iface=None):
    """Passively capture traffic involving `target_ip`; return summary rows.

    Raises EgressUnavailable if scapy/Npcap is not usable. Validates the IP so it
    can be put in the capture filter safely."""
    try:
        target = str(ipaddress.ip_address(target_ip))
    except ValueError:
        raise EgressUnavailable(f"not an IP address: {target_ip!r}")
    try:
        from scapy.all import sniff, IP, TCP, UDP, Raw
    except Exception as exc:
        raise EgressUnavailable(
            "scapy is required for egress capture (pip install scapy, and Npcap "
            f"on Windows). Detail: {exc}")

    flows = {}

    def handle(pkt):
        if IP not in pkt:
            return
        ip = pkt[IP]
        if ip.src == target:
            remote, direction = ip.dst, "out"
        elif ip.dst == target:
            remote, direction = ip.src, "in"
        else:
            return
        if TCP in pkt:
            proto = "TCP"
            port = pkt[TCP].dport if direction == "out" else pkt[TCP].sport
        elif UDP in pkt:
            proto = "UDP"
            port = pkt[UDP].dport if direction == "out" else pkt[UDP].sport
        else:
            return
        payload = bytes(pkt[Raw].load) if Raw in pkt else b""
        f = flows.setdefault((remote, int(port), proto),
                             {"out": 0, "in": 0, "bytes": 0, "class": ""})
        f[direction] += 1
        f["bytes"] += len(pkt)
        if f["class"] in ("", "unknown"):
            verdict = classify(proto, int(port), payload)
            if verdict != "unknown" or not f["class"]:
                f["class"] = verdict

    try:
        sniff(filter=f"host {target}", prn=handle, timeout=seconds,
              store=False, iface=iface)
    except KeyboardInterrupt:
        raise
    except Exception as exc:
        raise EgressUnavailable(f"capture failed (needs Npcap/privileges): {exc}")
    return summarize(flows)


def geolocate(ips, *, timeout=6.0):
    """Resolve public IPs to country/org via the free ip-api.com batch endpoint.

    Opt-in: only the given cloud IPs are sent, never anything about the user. No
    API key. Returns {ip: {country, cc, org, as}}, or {'_error': msg} on failure.
    """
    public = [ip for ip in dict.fromkeys(ips) if is_public(ip)][:100]
    if not public:
        return {}
    body = json.dumps([{"query": ip} for ip in public]).encode()
    url = "http://ip-api.com/batch?fields=query,country,countryCode,isp,org,as"
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "wifirecon"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception as exc:
        return {"_error": str(exc)}
    out = {}
    for item in data if isinstance(data, list) else []:
        out[item.get("query")] = {
            "country": item.get("country") or "?",
            "cc": item.get("countryCode") or "?",
            "org": item.get("org") or item.get("isp") or "?",
            "as": item.get("as") or "?",
        }
    return out
