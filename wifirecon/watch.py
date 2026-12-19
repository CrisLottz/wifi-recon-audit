"""Watch mode — periodic rescan with a diff against a saved baseline.

Answers "did anything change on my network?": a device that appeared or vanished,
a host that opened a new port, or a brand-new camera. The first round records a
baseline; each later round reports only what changed. The baseline lives in the
git-ignored reports/ dir, so it never leaves the machine.

The scan function is injectable, so the diff/state logic is unit-tested with no
network.
"""

import json
import os
import time

DEFAULT_STATE = os.path.join("reports", "watch_state.json")


def scan_once(scope):
    """One discovery + camera-hunt pass over `scope`; return the hosts."""
    from .discovery import discover
    from . import cameras
    hosts, _ = discover(scope, active=True)
    hosts, _ = cameras.hunt(hosts, scope=scope)
    return hosts


def _is_camera(labels):
    return any("camera" in l.lower() for l in labels)


def state_of(hosts):
    """Reduce hosts to a serializable baseline: {ip: {mac, ports, labels, camera}}."""
    state = {}
    for h in hosts:
        state[h.ip] = {
            "mac": h.mac or "",
            "ports": sorted(h.open_ports),
            "labels": list(h.labels),
            "camera": _is_camera(h.labels),
        }
    return state


def diff(old, new):
    """Compare two states; return new/gone hosts, per-host changes, new cameras."""
    old = old or {}
    new = new or {}
    new_hosts = [ip for ip in new if ip not in old]
    gone_hosts = [ip for ip in old if ip not in new]
    changed = []
    for ip in new:
        if ip not in old:
            continue
        o, n = old[ip], new[ip]
        added_ports = sorted(set(n["ports"]) - set(o["ports"]))
        added_labels = [l for l in n["labels"] if l not in o["labels"]]
        if added_ports or added_labels:
            changed.append({"ip": ip, "new_ports": added_ports,
                            "new_labels": added_labels})
    new_cameras = [ip for ip in new if new[ip]["camera"]
                   and not (old.get(ip, {}).get("camera"))]
    return {"new_hosts": sorted(new_hosts), "gone_hosts": sorted(gone_hosts),
            "changed": changed, "new_cameras": sorted(new_cameras)}


def has_changes(d):
    return bool(d["new_hosts"] or d["gone_hosts"] or d["changed"]
                or d["new_cameras"])


def format_changes(d, new_state):
    """Human-readable lines for a diff; empty list when nothing changed."""
    lines = []
    for ip in d["new_cameras"]:
        labels = ", ".join(new_state.get(ip, {}).get("labels", []))
        lines.append(f"[!] NEW CAMERA  {ip}  ({labels})")
    for ip in d["new_hosts"]:
        if ip in d["new_cameras"]:
            continue
        mac = new_state.get(ip, {}).get("mac", "")
        lines.append(f"[+] new host    {ip}  {mac}")
    for ip in d["gone_hosts"]:
        lines.append(f"[-] host gone   {ip}")
    for c in d["changed"]:
        bits = []
        if c["new_ports"]:
            bits.append("ports " + ",".join(str(p) for p in c["new_ports"]))
        if c["new_labels"]:
            bits.append("labels " + "; ".join(c["new_labels"]))
        lines.append(f"[~] changed     {c['ip']}  ({'; '.join(bits)})")
    return lines


def load_baseline(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def save_baseline(path, state):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2)


def run_once(scope, state_path=DEFAULT_STATE, *, scan=scan_once):
    """Scan once, diff against the saved baseline, save the new one.

    Returns (diff_dict, new_state, is_first_run)."""
    old = load_baseline(state_path)
    hosts = scan(scope)
    new_state = state_of(hosts)
    first = old is None
    d = diff(old or {}, new_state)
    save_baseline(state_path, new_state)
    return d, new_state, first


def watch(scope, *, interval=300, count=0, state_path=DEFAULT_STATE,
          scan=scan_once, emit=print, sleep=time.sleep):
    """Loop run_once every `interval` seconds, emitting changes.

    `count` rounds (0 = forever). The first round sets the baseline quietly."""
    done = 0
    while True:
        d, new_state, first = run_once(scope, state_path, scan=scan)
        if first:
            emit(f"baseline set: {len(new_state)} host(s) on {scope}")
        else:
            lines = format_changes(d, new_state)
            if lines:
                emit(f"-- {time.strftime('%Y-%m-%d %H:%M:%S')} --")
                for line in lines:
                    emit(line)
            else:
                emit(f"[ok] no changes ({len(new_state)} hosts)")
        done += 1
        if count and done >= count:
            return
        sleep(interval)
