"""Phase 2 — device fingerprinting.

Discovery (Phase 1) gives IP, MAC and the card vendor. That is often not enough
to tell a smart TV from a camera from a phone, especially now that phones
randomize their MAC. This phase asks the devices to describe themselves, using
the service-announcement protocols they already broadcast:

* SSDP / UPnP (M-SEARCH to 239.255.255.250:1900): smart TVs, media renderers,
  routers and many cameras answer with a SERVER string and a description URL.
  Pure standard library, no privileges.
* mDNS / Bonjour (zeroconf): Apple devices, Chromecasts, printers and some
  cameras advertise service types and friendly names. Needs the optional
  `zeroconf` package; skipped cleanly when it is absent.

Both are *passive-ish*: they send standard multicast queries to the local
segment, the same ones your phone sends to find a Chromecast. They do not touch
any single device directly — that starts in Phase 3.

The signals are folded back into each Host as a friendly hostname, a guessed
device type, and labels (e.g. "camera?").
"""

import re
import socket
import time

from . import identify

# substring (lowercased) in a SERVER/service/name  ->  (device_type, label)
# label is "" when the type alone is enough; "camera?" marks things to hunt in P3.
DEVICE_HINTS = [
    ("hikvision", ("IP camera (Hikvision)", "camera?")),
    ("dahua", ("IP camera (Dahua)", "camera?")),
    ("axis", ("IP camera (Axis)", "camera?")),
    ("ezviz", ("IP camera (EZVIZ)", "camera?")),
    ("ipcamera", ("IP camera", "camera?")),
    ("netcam", ("IP camera", "camera?")),
    ("rtsp", ("Media/streaming device", "camera?")),
    ("_axis-video", ("IP camera (Axis)", "camera?")),
    ("_rtsp._tcp", ("Media/streaming device", "camera?")),
    ("googlecast", ("Chromecast / Google", "")),
    ("_googlecast", ("Chromecast / Google", "")),
    ("airplay", ("AirPlay device (Apple)", "")),
    ("_airplay", ("AirPlay device (Apple)", "")),
    ("_raop", ("AirPlay audio (Apple)", "")),
    ("_spotify-connect", ("Speaker (Spotify Connect)", "")),
    ("roku", ("Roku", "")),
    ("_printer", ("Printer", "")),
    ("_ipp", ("Printer", "")),
    ("_pdl-datastream", ("Printer", "")),
    ("mediarenderer", ("Smart TV / media renderer", "")),
    ("dlnadoc", ("DLNA media device", "")),
    ("samsung", ("Samsung device (TV?)", "")),
    ("lg ", ("LG device (TV?)", "")),
    ("webos", ("LG webOS TV", "")),
    ("_homekit", ("HomeKit accessory", "")),
    ("_hap._tcp", ("HomeKit accessory", "")),
    ("espressif", ("ESP / Tuya-class IoT", "")),
    ("tuya", ("Tuya smart device", "")),
    ("router", ("Router / gateway", "")),
    ("openwrt", ("Router (OpenWrt)", "")),
]


def infer_device(*texts):
    """Return (device_type, label) from any descriptive strings, or ('', '')."""
    blob = " ".join(t for t in texts if t).lower()
    for needle, (dtype, label) in DEVICE_HINTS:
        if needle in blob:
            return dtype, label
    return "", ""


def _model_from_props(props):
    """Pull a model code from an mDNS TXT property dict. Apple's `_device-info`
    uses `model=`; AirPlay audio (`_raop`) uses `am=`. Keys/values may be bytes
    or str depending on the zeroconf version. Returns '' when absent."""
    if not props:
        return ""
    vals = {}
    try:
        items = props.items()
    except AttributeError:
        return ""
    for k, v in items:
        if not v:
            continue
        key = (k.decode("utf-8", "replace") if isinstance(k, bytes) else str(k)).lower()
        if key in ("model", "am"):
            val = v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v)
            val = val.strip()
            if val:
                vals[key] = val
    return vals.get("model") or vals.get("am") or ""


def _parse_headers(raw):
    """Parse an SSDP/HTTP response into a lowercased-key header dict."""
    headers = {}
    for line in raw.decode("utf-8", "replace").splitlines()[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()
    return headers


def ssdp_discover(timeout=3.0):
    """M-SEARCH the local segment; return {ip: {server, location, st, usn}}."""
    mcast = ("239.255.255.250", 1900)
    msg = "\r\n".join([
        "M-SEARCH * HTTP/1.1",
        "HOST: 239.255.255.250:1900",
        'MAN: "ssdp:discover"',
        "MX: 2",
        "ST: ssdp:all",
        "", "",
    ]).encode()

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    s.settimeout(timeout)
    results = {}
    try:
        s.sendto(msg, mcast)
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                data, addr = s.recvfrom(65507)
            except socket.timeout:
                break
            except OSError:
                break
            h = _parse_headers(data)
            entry = results.setdefault(addr[0], {})
            for key in ("server", "location", "st", "usn"):
                if h.get(key) and key not in entry:
                    entry[key] = h[key]
    finally:
        s.close()
    return results


def _make_zeroconf(iface_ip):
    """Build a Zeroconf bound to a specific interface IP when given.

    On a multi-adapter Windows host (Hyper-V / VM virtual adapters) the default
    binding often lands on the wrong interface, so mDNS sees nothing. Binding to
    the primary IPv4 fixes that; fall back to the default if the version rejects
    the argument."""
    from zeroconf import Zeroconf
    if iface_ip:
        try:
            return Zeroconf(interfaces=[iface_ip])
        except Exception:
            pass
    return Zeroconf()


def mdns_discover(timeout=3.0, service_types=None, iface_ip=None):
    """Browse common mDNS service types; return {ip: {names, services, model}}.

    Binds to `iface_ip` when given (see _make_zeroconf). Needs the optional
    `zeroconf` package; returns ({}, note) when missing."""
    try:
        from zeroconf import ServiceBrowser
    except Exception:
        return {}, "zeroconf not installed (pip install zeroconf) — mDNS skipped"

    service_types = service_types or [
        "_googlecast._tcp.local.", "_airplay._tcp.local.", "_raop._tcp.local.",
        "_spotify-connect._tcp.local.", "_printer._tcp.local.",
        "_ipp._tcp.local.", "_pdl-datastream._tcp.local.",
        "_hap._tcp.local.", "_axis-video._tcp.local.", "_rtsp._tcp.local.",
        "_http._tcp.local.", "_workstation._tcp.local.",
        # Apple service types that carry a model= TXT (and help spot iPhones/iPads)
        "_device-info._tcp.local.", "_companion-link._tcp.local.",
        "_rdlink._tcp.local.",
    ]
    found = {}

    class _Listener:
        def _record(self, zc, type_, name):
            try:
                info = zc.get_service_info(type_, name, timeout=1500)
            except Exception:
                return
            if not info:
                return
            model = _model_from_props(getattr(info, "properties", None))
            for addr in info.parsed_addresses():
                e = found.setdefault(
                    addr, {"names": set(), "services": set(), "model": ""})
                e["names"].add(info.server.rstrip(".") if info.server else name)
                e["services"].add(type_)
                if model and not e.get("model"):
                    e["model"] = model

        add_service = lambda self, zc, t, n: self._record(zc, t, n)
        update_service = lambda self, zc, t, n: self._record(zc, t, n)
        remove_service = lambda self, zc, t, n: None

    zc = _make_zeroconf(iface_ip)
    try:
        listener = _Listener()
        for st in service_types:
            ServiceBrowser(zc, st, listener)
        time.sleep(timeout)
    finally:
        zc.close()
    return found, ""


def enrich(hosts, *, timeout=3.0, scope=None, iface_ip=None):
    """Fold SSDP + mDNS signals into the host list, enriching hosts already found
    and adding any new IPs that answered (passive discovery often misses devices
    this machine has not talked to). Returns (hosts, note).

    New hosts carry no MAC (SSDP/mDNS only reveal an IP); `scope`, when given,
    keeps additions inside the declared subnet. mDNS binds to `iface_ip` (the
    primary IPv4 by default) so it works on multi-adapter hosts."""
    from .discovery import Host  # local import avoids a cycle at module load
    import ipaddress
    if iface_ip is None:
        from . import net as _net
        iface_ip = _net.primary_ipv4()

    by_ip = {h.ip: h for h in hosts}
    net = ipaddress.ip_network(scope, strict=False) if scope else None
    notes = []

    def _host_for(ip):
        if net is not None:
            try:
                if ipaddress.ip_address(ip) not in net:
                    return None
            except ValueError:
                return None
        host = by_ip.get(ip)
        if host is None:
            host = Host(ip=ip, mac="", source="ssdp/mdns")
            by_ip[ip] = host
            hosts.append(host)
        return host

    ssdp = ssdp_discover(timeout=timeout)
    for ip, info in ssdp.items():
        host = _host_for(ip)
        if host is None:
            continue
        dtype, label = infer_device(info.get("server", ""), info.get("st", ""),
                                    info.get("usn", ""))
        _apply(host, dtype, label)
    notes.append(f"SSDP: {len(ssdp)} responders")

    mdns, mnote = mdns_discover(timeout=timeout, iface_ip=iface_ip)
    if mnote:
        notes.append(mnote)
    else:
        for ip, info in mdns.items():
            host = _host_for(ip)
            if host is None:
                continue
            if info["names"] and not host.hostname:
                host.hostname = sorted(info["names"])[0]
            if info.get("model") and not host.model:
                host.model = info["model"]
                friendly = identify.model_label(host.model)
                if friendly and friendly not in host.labels:
                    host.labels.insert(0, friendly)
            dtype, label = infer_device(" ".join(sorted(info["names"])),
                                        " ".join(sorted(info["services"])))
            _apply(host, dtype, label)
        notes.append(f"mDNS: {len(mdns)} responders")

    return hosts, "; ".join(notes)


def _apply(host, dtype, label):
    if dtype and dtype not in host.labels:
        host.labels.append(dtype)
    if label and label not in host.labels:
        host.labels.append(label)


# Apple service types that carry a model and help pin down one device.
_APPLE_SERVICES = [
    "_device-info._tcp.local.", "_airplay._tcp.local.", "_raop._tcp.local.",
    "_companion-link._tcp.local.", "_rdlink._tcp.local.",
    "_homekit._tcp.local.",
]


def _model_from_txt(rdata):
    """Pull a model (`model=` or AirPlay `am=`) from a TXT record's data, whether
    scapy gives it as a list of byte strings or one length-prefixed blob."""
    items = list(rdata) if isinstance(rdata, (list, tuple)) else ([rdata] if rdata else [])
    vals = {}
    for t in items:
        if isinstance(t, (bytes, bytearray)):
            try:
                t = t.decode("utf-8", "replace")
            except Exception:
                continue
        # a raw blob joins entries with their length byte (a control char)
        for part in re.split(r"[\x00-\x1f]", t):
            if "=" in part:
                k, _, v = part.partition("=")
                k, v = k.strip().lower(), v.strip()
                if k in ("model", "am") and v:
                    vals[k] = v
    return vals.get("model") or vals.get("am") or ""


def _dns_rrs(resp, DNSRR):
    """Flatten the answer/authority/additional RRs of a scapy DNS packet.

    Handles both scapy layouts: a payload chain of DNSRR (older) and a list-like
    of DNSRR (scapy >= 2.5)."""
    out = []
    for section in ("an", "ns", "ar"):
        rr = getattr(resp, section, None)
        if rr is None:
            continue
        if isinstance(rr, DNSRR):
            guard = 0
            while isinstance(rr, DNSRR) and guard < 120:
                out.append(rr)
                rr = rr.payload
                guard += 1
        else:
            try:
                out.extend(list(rr))
            except TypeError:
                pass
    return out


def mdns_unicast(ip, *, timeout=2.0, iface_ip=None, service_types=None):
    """Ask one host directly over unicast mDNS what it is: ({names, services,
    model}, note).

    Sends a QU (unicast-response) query straight to ip:5353, so the answer comes
    back to our own socket through the firewall's stateful path — it works where
    listening for multicast fails (inbound 5353 blocked, the gateway not relaying
    multicast between wired and Wi-Fi). Needs scapy to build/parse the packet."""
    try:
        from scapy.all import DNS, DNSQR, DNSRR
    except Exception:
        return {}, "scapy not installed — unicast mDNS skipped"
    service_types = service_types or _APPLE_SERVICES
    # QU bit = top bit of qclass (0x8000) | IN (1).
    qd = [DNSQR(qname="_services._dns-sd._udp.local", qtype="PTR", qclass=0x8001)]
    for st in service_types:
        qd.append(DNSQR(qname=st.rstrip("."), qtype="PTR", qclass=0x8001))
    try:
        pkt = bytes(DNS(id=0, rd=0, qd=qd))
    except Exception as exc:
        return {}, f"could not build query: {exc}"

    def _attempt(bind):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        names, services, model = set(), set(), ""
        try:
            if bind and iface_ip:
                try:
                    s.bind((iface_ip, 0))
                except OSError:
                    pass
            s.settimeout(timeout)
            s.sendto(pkt, (ip, 5353))
            end = time.monotonic() + timeout
            while time.monotonic() < end:
                try:
                    data, addr = s.recvfrom(9000)
                except (socket.timeout, OSError):
                    break
                if addr[0] != ip:
                    continue
                try:
                    resp = DNS(data)
                except Exception:
                    continue
                for rr in _dns_rrs(resp, DNSRR):
                    rrname = getattr(rr, "rrname", b"")
                    if isinstance(rrname, bytes):
                        rrname = rrname.decode("utf-8", "replace")
                    rrname = str(rrname).rstrip(".")
                    rtype = getattr(rr, "type", None)
                    if rtype == 16:  # TXT
                        m = _model_from_txt(getattr(rr, "rdata", None))
                        if m and not model:
                            model = m
                    elif rtype in (12, 33) and rrname:  # PTR / SRV
                        services.add(rrname)
                    elif rtype == 1 and rrname:  # A
                        names.add(rrname)
        except OSError as exc:
            return None, exc
        finally:
            s.close()
        info = {}
        if names:
            info["names"] = names
        if services:
            info["services"] = services
        if model:
            info["model"] = model
        return info, None

    info, err = _attempt(True)
    if err is not None and iface_ip:
        info, err = _attempt(False)   # retry unbound (e.g. loopback targets)
    if err is not None:
        return {}, f"send failed: {err}"
    return info, ""


def device_info_for(ip, *, timeout=3.0, iface_ip=None):
    """Return what the host at `ip` announces over mDNS: ({names, services,
    model}, note).

    Tries a direct unicast query first (works when multicast is blocked), then
    falls back to an interface-bound multicast browse. ({}, '') means the host did
    not answer (asleep, mDNS blocked both ways, or simply not advertising)."""
    if iface_ip is None:
        from . import net as _net
        iface_ip = _net.primary_ipv4()
    info, unote = mdns_unicast(ip, timeout=min(timeout, 2.5), iface_ip=iface_ip)
    if info.get("model"):
        return info, ""
    found, bnote = mdns_discover(timeout=timeout, service_types=_APPLE_SERVICES,
                                 iface_ip=iface_ip)
    binfo = found.get(ip, {})
    if binfo.get("model") or binfo:
        return binfo, bnote
    return info, (bnote or unote)
