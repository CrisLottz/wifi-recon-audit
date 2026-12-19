"""Map a MAC address to its hardware vendor via the IEEE OUI (first 3 octets).

A full lookup needs the IEEE OUI registry (a large text file). Rather than ship
or fetch megabytes, the template reads an optional local OUI file if the operator
provides one (HDASH-style: path via WIFIRECON_OUI), and otherwise falls back to a
small built-in table of vendors that matter for a home camera audit. The point of
the vendor is a hint ("this looks like a Hikvision camera"), not forensic proof.
"""

import os

# Just enough to flag common IoT / camera makers and a few everyday devices.
# Keys are the uppercased OUI with no separators. Extend freely.
_BUILTIN = {
    "B827EB": "Raspberry Pi Foundation",
    "DCA632": "Raspberry Pi (Trading)",
    "3C5282": "Hangzhou Dahua",            # Dahua cameras
    "40163B": "Hikvision",
    "4CBD8F": "Hikvision",
    "BCAD28": "Hangzhou Hikvision",
    "C0566C": "Hangzhou Ezviz",            # Hikvision consumer brand
    "F4F5DB": "Espressif / Tuya-class IoT",
    "A020A6": "Espressif",
    "7CDFA1": "Espressif",
    "FC23CD": "Shenzhen Bilian (Yoosee/Gwell cams)",   # no-name Yoosee cameras
    "D4F547": "Amazon (Echo/Ring)",
    "FCA183": "Amazon",
    "B0C554": "D-Link",
    "00408C": "Axis Communications",       # pro IP cameras
    "ACCC8E": "Axis Communications",
}


def _load_registry():
    path = os.environ.get("WIFIRECON_OUI")
    if not path or not os.path.exists(path):
        return {}
    table = {}
    # IEEE "oui.txt" lines look like: "AC-DE-48   (hex)   Vendor Name"
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if "(hex)" in line:
                left, _, name = line.partition("(hex)")
                oui = left.strip().replace("-", "").replace(":", "").upper()
                if len(oui) == 6:
                    table[oui] = name.strip()
    return table


_REGISTRY = None


def vendor(mac):
    """Return the vendor name for a MAC, or '' when unknown.

    A locally-administered / randomized MAC (common on modern phones) has the
    second-least-significant bit of the first octet set; we label those so the
    report does not pretend a random address identifies a maker."""
    global _REGISTRY
    if _REGISTRY is None:
        _REGISTRY = _load_registry()
    clean = mac.replace(":", "").replace("-", "").upper()
    if len(clean) < 6:
        return ""
    try:
        first_octet = int(clean[:2], 16)
    except ValueError:
        return ""
    if first_octet & 0b10:
        return "(randomized MAC)"
    oui = clean[:6]
    return _REGISTRY.get(oui) or _BUILTIN.get(oui, "")
