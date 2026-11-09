"""Network helpers: find the local subnet to scan, with no hard-coded addresses.

Keeping this guesswork out of the scanner is what lets the toolkit run on any
network instead of one person's home range. The caller can always override the
detected subnet with an explicit CIDR.
"""

import ipaddress
import socket


def primary_ipv4():
    """The IPv4 address of the interface that reaches the default gateway.

    Opening a UDP socket toward a public address picks the outbound interface
    without sending anything, so it works offline-ish and needs no privileges."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def local_subnet(prefix=24):
    """Best guess at the local network as a CIDR string (e.g. 192.168.1.0/24).

    Most home routers use a /24; the prefix is overridable for other layouts.
    Returns None when there is no usable IPv4 interface."""
    ip = primary_ipv4()
    if not ip:
        return None
    net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    return str(net)


def hosts(cidr):
    """Iterate the usable host addresses of a CIDR as strings."""
    return [str(h) for h in ipaddress.ip_network(cidr, strict=False).hosts()]
