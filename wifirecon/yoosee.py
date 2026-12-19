"""Yoosee / Gwell discovery over UDP — find these cameras without the app.

Cameras in the Yoosee/Gwell family (Shenzhen Bilian OEM) are often invisible to
ONVIF WS-Discovery and SSDP/mDNS, but they betray themselves on two UDP channels,
both captured from a real device on an owned network:

* The vendor app finds cameras by broadcasting a fixed 28-byte probe to UDP 8899
  on the subnet; cameras that speak this dialect reply unicast. We replicate that
  probe so the toolkit — not the app — triggers and collects the replies.
* The camera announces itself to the cloud with a broadcast beacon to UDP 10167
  that carries a hex device-id string. Listening for it is fully passive: we send
  nothing and still learn a camera is present and its id.

Both are standard-library UDP, no privileges and no Npcap. The active probe is
network-active, so the CLI puts it behind the same authorization gate as the rest
of the toolkit; the passive listen sends nothing but is scoped the same way.
"""

import ipaddress
import re
import select
import socket
import time

PROBE_PORT = 8899       # where the app broadcasts its LAN search
BEACON_PORT = 10167     # where the camera broadcasts its cloud announce

# The 28-byte Gwell LAN-search probe, exactly as captured from the app. Only the
# byte at index 12 varies (a sequence counter); everything else is constant,
# including the 92 e0 1b 00 app-signature run and the trailing 01 02 0a 00 c4 22.
_PROBE_TEMPLATE = bytes.fromhex(
    "70021c000000000000000000"  # 0..11  magic 70 02, length 1c 00, zeros
    "00"                        # 12     sequence byte (overwritten)
    "92e01b000000000000"        # 13..21 app signature + zeros
    "01020a00c422"              # 22..27 trailer
)
assert len(_PROBE_TEMPLATE) == 28

# the ASCII hex id the beacon carries after its 6-byte header
_HEX_RUN = re.compile(rb"[0-9a-fA-F]{16,}")


def build_probe(seq=1):
    """Return the 28-byte Gwell search probe with sequence byte `seq`."""
    b = bytearray(_PROBE_TEMPLATE)
    b[12] = seq & 0xFF
    return bytes(b)


def _is_own_probe(data):
    """True if `data` is an echo of a probe we built (any sequence byte).

    Multi-homed Windows hosts reflect a subnet broadcast back through virtual
    adapters, so our own packets return to us; this filters them out."""
    return (len(data) == 28
            and data[:12] == _PROBE_TEMPLATE[:12]
            and data[13:] == _PROBE_TEMPLATE[13:])


def parse_beacon(data):
    """Extract the hex device-id from a :10167 announce beacon, or '' if none.

    The payload starts with a 6-byte header (01 00 00 00 00 00) followed by an
    ASCII hex id; we take the first long hex run anywhere in the payload so a
    firmware variant that shifts the header still yields the id."""
    m = _HEX_RUN.search(data)
    return m.group(0).decode("ascii") if m else ""


def scope_for(iface_ip, prefix=24):
    """The /24 (by default) CIDR an interface IP sits in, for the consent gate."""
    return str(ipaddress.ip_network(f"{iface_ip}/{prefix}", strict=False))


def active_probe(bcast, iface_ip, seconds=10.0):
    """Broadcast the Gwell probe and collect unicast replies.

    Returns {ip: raw_reply_bytes} for every host that answered (excluding our own
    reflected probes). Binds to `iface_ip` so the broadcast leaves only the Wi-Fi
    interface, not the VM/host-only adapters."""
    tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tx.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    tx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tx.bind((iface_ip, 0))
    found = {}
    try:
        end = time.monotonic() + seconds
        seq = 1
        next_send = 0.0
        while time.monotonic() < end:
            now = time.monotonic()
            if now >= next_send:
                try:
                    tx.sendto(build_probe(seq), (bcast, PROBE_PORT))
                except OSError:
                    pass
                seq = (seq + 1) & 0xFF
                next_send = now + 1.0
            r, _, _ = select.select([tx], [], [], 0.3)
            if r:
                try:
                    data, addr = tx.recvfrom(4096)
                except OSError:
                    continue
                if _is_own_probe(data):
                    continue
                found.setdefault(addr[0], data)
    finally:
        tx.close()
    return found


def passive_listen(seconds=10.0, port=BEACON_PORT):
    """Listen (sending nothing) for :10167 announce beacons.

    Returns {ip: device_id}. Binds to INADDR_ANY because a subnet/limited
    broadcast is not delivered to a socket bound to a specific unicast IP."""
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    rx.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    found = {}
    try:
        rx.bind(("", port))
    except OSError:
        rx.close()
        return found
    try:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            r, _, _ = select.select([rx], [], [], 0.3)
            if not r:
                continue
            try:
                data, addr = rx.recvfrom(4096)
            except OSError:
                continue
            dev = parse_beacon(data)
            if dev and addr[0] not in found:
                found[addr[0]] = dev
    finally:
        rx.close()
    return found


def discover(iface_ip, *, bcast=None, seconds=10.0, do_active=True,
             do_passive=True):
    """Find Yoosee/Gwell cameras via the 8899 probe and/or the 10167 beacon.

    Returns {ip: {"via": [...], "device_id": str}}. `bcast` defaults to the
    directed broadcast of the iface's /24."""
    if bcast is None:
        net = ipaddress.ip_network(f"{iface_ip}/24", strict=False)
        bcast = str(net.broadcast_address)

    results = {}
    if do_active:
        for ip, raw in active_probe(bcast, iface_ip, seconds=seconds).items():
            entry = results.setdefault(ip, {"via": [], "device_id": ""})
            entry["via"].append("8899-probe")
    if do_passive:
        for ip, dev in passive_listen(seconds=seconds).items():
            entry = results.setdefault(ip, {"via": [], "device_id": ""})
            entry["via"].append("10167-beacon")
            if dev:
                entry["device_id"] = dev
    return results
