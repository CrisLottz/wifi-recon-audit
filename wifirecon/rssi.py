"""Phase 4 — RSSI proximity meter.

Once a camera (or any device) is found, this helps you physically locate it: walk
around with a laptop while the tool shows a live, smoothed signal-strength bar for
that one MAC. The signal climbs as you near the device and drops behind walls, so
you can home in on where a camera actually is.

RSSI is read from the 802.11 RadioTap header of frames to/from the target MAC,
which means the Wi-Fi adapter must be in **monitor mode**. That is normal on
Linux/macOS with a capable adapter; most Windows drivers cannot do it, so there
the tool fails with a clear message instead of pretending.

The math and formatting here are plain functions with no I/O, so they are unit
tested; only `monitor()` touches the radio.
"""

NEAR_DBM = -45      # at/above this: essentially on top of the device
FAR_DBM = -90       # at/below this: as weak as we chart


class MonitorUnavailable(RuntimeError):
    """Raised when monitor-mode capture is not possible on this machine."""


def ema(prev, sample, alpha=0.3):
    """Exponential moving average, to steady a jumpy RSSI reading."""
    return sample if prev is None else (alpha * sample + (1 - alpha) * prev)


def dbm_bar(dbm, width=30):
    """A text strength bar for an RSSI in dBm, scaled FAR_DBM..NEAR_DBM."""
    span = NEAR_DBM - FAR_DBM
    frac = (dbm - FAR_DBM) / span
    frac = 0.0 if frac < 0 else 1.0 if frac > 1 else frac
    filled = round(frac * width)
    return "[" + "#" * filled + "-" * (width - filled) + "]"


def dbm_quality(dbm):
    """A plain-language read on how close the device is."""
    if dbm >= NEAR_DBM:
        return "VERY CLOSE (same spot)"
    if dbm >= -58:
        return "close (same room)"
    if dbm >= -70:
        return "nearby"
    if dbm >= -80:
        return "through a wall / far"
    return "very weak / edge of range"


def frame_signal(pkt):
    """RadioTap signal (dBm) of a sniffed frame, or None if it carries none."""
    sig = getattr(pkt, "dBm_AntSignal", None)
    try:
        return int(sig) if sig is not None else None
    except (TypeError, ValueError):
        return None


def frame_matches(pkt, target_mac):
    """True if the frame's src/dst/BSSID matches the target MAC."""
    target = target_mac.lower()
    for attr in ("addr1", "addr2", "addr3"):
        val = getattr(pkt, attr, None)
        if val and val.lower() == target:
            return True
    return False


def monitor(target_mac, *, iface=None, seconds=30, alpha=0.3, on_sample=None):
    """Sniff frames to/from `target_mac` in monitor mode and track smoothed RSSI.

    Calls `on_sample(raw_dbm, smoothed_dbm)` per matching frame. Returns a state
    dict (count, last, ema). Raises MonitorUnavailable when monitor-mode capture
    is not possible (no scapy, no privileges, or a driver that can't do it)."""
    try:
        from scapy.all import sniff
    except Exception as exc:  # ImportError / Npcap load failure
        raise MonitorUnavailable(f"scapy is unavailable ({exc})")

    target = target_mac.lower()
    state = {"ema": None, "count": 0, "last": None}

    def handle(pkt):
        if not frame_matches(pkt, target):
            return
        sig = frame_signal(pkt)
        if sig is None:
            return
        state["ema"] = ema(state["ema"], sig, alpha)
        state["last"] = sig
        state["count"] += 1
        if on_sample:
            on_sample(sig, state["ema"])

    try:
        sniff(iface=iface, prn=handle, timeout=seconds, store=False, monitor=True)
    except KeyboardInterrupt:
        raise
    except Exception as exc:
        # scapy raises its own Scapy_Exception (e.g. "Npcap 802.11 support is NOT
        # enabled") as well as OSError/ValueError depending on the platform; any
        # failure to start the capture means monitor mode is unavailable here.
        raise MonitorUnavailable(
            "monitor-mode capture failed - RSSI needs a Wi-Fi adapter in monitor "
            "mode (Linux/macOS with a capable adapter; most Windows drivers "
            f"cannot). Detail: {exc}")
    return state
