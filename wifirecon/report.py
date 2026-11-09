"""Render discovered hosts as a Markdown table or JSON.

Kept separate from scanning so the same results can go to a file, a terminal or a
later phase without the scanner knowing about output formats.
"""

import json
import socket


def resolve_hostnames(hosts):
    """Fill in reverse-DNS names where the resolver answers; leave blank otherwise."""
    for h in hosts:
        if h.hostname:
            continue
        try:
            h.hostname = socket.gethostbyaddr(h.ip)[0]
        except (OSError, socket.herror):
            h.hostname = ""
    return hosts


def _ip_key(ip):
    try:
        return tuple(int(p) for p in ip.split("."))
    except ValueError:
        return (0,)


def to_markdown(hosts, *, scope="", method=""):
    hosts = sorted(hosts, key=lambda h: _ip_key(h.ip))
    lines = ["# Wi-Fi recon — host inventory", ""]
    if scope:
        lines.append(f"- **Scope:** `{scope}`")
    if method:
        lines.append(f"- **Discovery:** {method}")
    lines.append(f"- **Hosts found:** {len(hosts)}")
    show_ports = any(h.open_ports for h in hosts)
    if show_ports:
        lines += ["", "| IP | MAC | Vendor | Hostname | Open ports | Labels |",
                  "|----|-----|--------|----------|------------|--------|"]
        for h in hosts:
            ports = ", ".join(str(p) for p in h.open_ports)
            lines.append(f"| {h.ip} | `{h.mac or '—'}` | {h.vendor or '—'} | "
                         f"{h.hostname or '—'} | {ports or '—'} | "
                         f"{', '.join(h.labels) or '—'} |")
    else:
        lines += ["", "| IP | MAC | Vendor | Hostname | Labels |",
                  "|----|-----|--------|----------|--------|"]
        for h in hosts:
            lines.append(f"| {h.ip} | `{h.mac or '—'}` | {h.vendor or '—'} | "
                         f"{h.hostname or '—'} | {', '.join(h.labels) or '—'} |")
    return "\n".join(lines) + "\n"


def to_json(hosts, *, scope="", method=""):
    return json.dumps({
        "scope": scope, "method": method, "count": len(hosts),
        "hosts": [h.as_dict() for h in sorted(hosts, key=lambda h: _ip_key(h.ip))],
    }, indent=2) + "\n"
