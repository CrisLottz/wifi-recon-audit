"""Phase 1 — host discovery.

Two ways to learn which hosts are up, so the template runs whether or not the
operator has packet-capture privileges:

* active ARP sweep (scapy): sends ARP requests across the subnet and listens for
  replies. Fast and complete, but needs admin/root and, on Windows, Npcap.
* passive ARP-table read: parses the OS ARP cache (`arp -a`). No privileges and
  no packets, but only shows hosts this machine has already talked to, so it is
  a fallback and a cross-check, not a substitute.

Both return the same `Host` records, so the rest of the toolkit does not care
which produced them.
"""

import ipaddress
import re
import subprocess
from dataclasses import dataclass, field

from . import oui


@dataclass
class Host:
    ip: str
    mac: str
    vendor: str = ""
    hostname: str = ""
    source: str = ""          # "arp-sweep" or "arp-table"
    model: str = ""           # raw model code announced over mDNS, e.g. iPhone15,2
    open_ports: list = field(default_factory=list)
    labels: list = field(default_factory=list)   # filled by later phases

    def as_dict(self):
        return {
            "ip": self.ip, "mac": self.mac, "vendor": self.vendor,
            "hostname": self.hostname, "source": self.source,
            "model": self.model,
            "open_ports": self.open_ports, "labels": self.labels,
        }


def _normalize_mac(mac):
    clean = mac.lower().replace("-", ":")
    parts = [p.zfill(2) for p in clean.split(":") if p]
    return ":".join(parts) if len(parts) == 6 else mac.lower()


def arp_sweep(cidr, timeout=2.0):
    """Active ARP sweep with scapy. Raises RuntimeError if scapy/privileges are
    unavailable, so the caller can fall back to the passive table."""
    try:
        from scapy.all import ARP, Ether, srp  # imported lazily: optional dep
    except Exception as exc:  # ImportError, or Npcap load failure on Windows
        raise RuntimeError(f"scapy unavailable ({exc})")

    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr)
    try:
        answered, _ = srp(packet, timeout=timeout, verbose=False)
    except (OSError, PermissionError) as exc:
        raise RuntimeError(f"ARP sweep needs elevated privileges ({exc})")

    hosts = {}
    for _, reply in answered:
        mac = _normalize_mac(reply.hwsrc)
        hosts[reply.psrc] = Host(ip=reply.psrc, mac=mac,
                                 vendor=oui.vendor(mac), source="arp-sweep")
    return list(hosts.values())


_ARP_LINE = re.compile(
    r"(\d{1,3}(?:\.\d{1,3}){3}).*?"
    r"([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})"
)


def _in_scope(ip, cidr):
    """Keep real unicast hosts, drop multicast/broadcast, and (when a scope is
    given) anything outside it — the OS ARP cache mixes in multicast groups and
    other interfaces' subnets (e.g. VM host-only networks)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_multicast or addr.is_unspecified or addr.is_loopback:
        return False
    if cidr:
        net = ipaddress.ip_network(cidr, strict=False)
        if addr not in net or addr in (net.network_address, net.broadcast_address):
            return False
    return True


def arp_table(cidr=None):
    """Passive discovery: parse this machine's ARP cache. No privileges needed.
    When `cidr` is given, results are limited to that subnet."""
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True,
                             timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    hosts = {}
    for line in out.splitlines():
        m = _ARP_LINE.search(line)
        if not m:
            continue
        ip, raw_mac = m.group(1), m.group(2)
        mac = _normalize_mac(raw_mac)
        if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            continue
        if not _in_scope(ip, cidr):
            continue
        hosts[ip] = Host(ip=ip, mac=mac, vendor=oui.vendor(mac),
                         source="arp-table")
    return list(hosts.values())


def discover(cidr, *, active=True, timeout=2.0):
    """Discover hosts on `cidr`, preferring the active sweep and falling back to
    the passive table. Returns (hosts, method_note)."""
    if active:
        try:
            found = arp_sweep(cidr, timeout=timeout)
            if found:
                return found, "arp-sweep"
        except RuntimeError as exc:
            note = str(exc)
            found = arp_table(cidr)
            return found, f"arp-table (sweep failed: {note})"
    return arp_table(cidr), "arp-table"
