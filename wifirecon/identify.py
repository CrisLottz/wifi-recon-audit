"""Turn the raw signals on a Host into one human-readable device label.

The most specific signal we can get without the vendor's app or any credentials
is the model an Apple device announces over mDNS: the `_device-info._tcp` TXT
record (and AirPlay/`_raop`) carries a `model=` identifier such as `iPhone15,2`,
which maps to a marketing name (`iPhone 14 Pro`). This works even when the phone
randomizes its MAC, because it is advertised, not derived from the address.

Honest limits:
* It only works when the device actually announces the model. Apple devices
  usually do; Android phones and most IoT do not, so they fall back to a device
  type (from SSDP/mDNS service hints) or the OUI vendor, and to "(randomized
  MAC)" / "unknown device" when there is nothing to go on.
* The code->name table is a curated, verified subset (sources: the ElfSundae and
  pluwen community model lists). An Apple identifier we don't have is shown raw,
  never guessed.
"""

import re

# Apple product identifier (as announced in mDNS `model=`) -> marketing name.
# Verified against community model lists; extend freely, keep it honest.
APPLE_MODELS = {
    # iPhone (2019+)
    "iPhone12,1": "iPhone 11",
    "iPhone12,3": "iPhone 11 Pro",
    "iPhone12,5": "iPhone 11 Pro Max",
    "iPhone12,8": "iPhone SE (2nd gen)",
    "iPhone13,1": "iPhone 12 mini",
    "iPhone13,2": "iPhone 12",
    "iPhone13,3": "iPhone 12 Pro",
    "iPhone13,4": "iPhone 12 Pro Max",
    "iPhone14,2": "iPhone 13 Pro",
    "iPhone14,3": "iPhone 13 Pro Max",
    "iPhone14,4": "iPhone 13 mini",
    "iPhone14,5": "iPhone 13",
    "iPhone14,6": "iPhone SE (3rd gen)",
    "iPhone14,7": "iPhone 14",
    "iPhone14,8": "iPhone 14 Plus",
    "iPhone15,2": "iPhone 14 Pro",
    "iPhone15,3": "iPhone 14 Pro Max",
    "iPhone15,4": "iPhone 15",
    "iPhone15,5": "iPhone 15 Plus",
    "iPhone16,1": "iPhone 15 Pro",
    "iPhone16,2": "iPhone 15 Pro Max",
    "iPhone17,3": "iPhone 16",
    "iPhone17,4": "iPhone 16 Plus",
    "iPhone17,1": "iPhone 16 Pro",
    "iPhone17,2": "iPhone 16 Pro Max",
    "iPhone17,5": "iPhone 16e",
    "iPhone18,1": "iPhone 17 Pro",
    "iPhone18,2": "iPhone 17 Pro Max",
    "iPhone18,3": "iPhone 17",
    "iPhone18,4": "iPhone Air",
    "iPhone18,5": "iPhone 17e",
    # iPad (2019+)
    "iPad7,11": "iPad (7th gen)",
    "iPad7,12": "iPad (7th gen)",
    "iPad8,1": "iPad Pro 11-inch (1st gen)",
    "iPad8,2": "iPad Pro 11-inch (1st gen)",
    "iPad8,3": "iPad Pro 11-inch (1st gen)",
    "iPad8,4": "iPad Pro 11-inch (1st gen)",
    "iPad8,5": "iPad Pro 12.9-inch (3rd gen)",
    "iPad8,6": "iPad Pro 12.9-inch (3rd gen)",
    "iPad8,7": "iPad Pro 12.9-inch (3rd gen)",
    "iPad8,8": "iPad Pro 12.9-inch (3rd gen)",
    "iPad8,9": "iPad Pro 11-inch (2nd gen)",
    "iPad8,10": "iPad Pro 11-inch (2nd gen)",
    "iPad8,11": "iPad Pro 12.9-inch (4th gen)",
    "iPad8,12": "iPad Pro 12.9-inch (4th gen)",
    "iPad11,1": "iPad mini (5th gen)",
    "iPad11,2": "iPad mini (5th gen)",
    "iPad11,3": "iPad Air (3rd gen)",
    "iPad11,4": "iPad Air (3rd gen)",
    "iPad11,6": "iPad (8th gen)",
    "iPad11,7": "iPad (8th gen)",
    "iPad12,1": "iPad (9th gen)",
    "iPad12,2": "iPad (9th gen)",
    "iPad13,1": "iPad Air (4th gen)",
    "iPad13,2": "iPad Air (4th gen)",
    "iPad13,4": "iPad Pro 11-inch (3rd gen)",
    "iPad13,5": "iPad Pro 11-inch (3rd gen)",
    "iPad13,6": "iPad Pro 11-inch (3rd gen)",
    "iPad13,7": "iPad Pro 11-inch (3rd gen)",
    "iPad13,8": "iPad Pro 12.9-inch (5th gen)",
    "iPad13,9": "iPad Pro 12.9-inch (5th gen)",
    "iPad13,10": "iPad Pro 12.9-inch (5th gen)",
    "iPad13,11": "iPad Pro 12.9-inch (5th gen)",
    "iPad13,16": "iPad Air (5th gen)",
    "iPad13,17": "iPad Air (5th gen)",
    "iPad13,18": "iPad (10th gen)",
    "iPad13,19": "iPad (10th gen)",
    "iPad14,1": "iPad mini (6th gen)",
    "iPad14,2": "iPad mini (6th gen)",
    "iPad14,3": "iPad Pro 11-inch (4th gen)",
    "iPad14,4": "iPad Pro 11-inch (4th gen)",
    "iPad14,5": "iPad Pro 12.9-inch (6th gen)",
    "iPad14,6": "iPad Pro 12.9-inch (6th gen)",
    # Apple TV
    "AppleTV5,3": "Apple TV HD",
    "AppleTV6,2": "Apple TV 4K",
    "AppleTV11,1": "Apple TV 4K (2nd gen)",
    "AppleTV14,1": "Apple TV 4K (3rd gen)",
    # HomePod
    "AudioAccessory1,1": "HomePod",
    "AudioAccessory1,2": "HomePod",
    "AudioAccessory5,1": "HomePod mini",
    "AudioAccessory6,1": "HomePod (2nd gen)",
    "AudioAccessory11,1": "HomePod mini (2nd gen)",
    # Apple Watch
    "Watch5,1": "Apple Watch Series 5 (40mm)",
    "Watch5,2": "Apple Watch Series 5 (44mm)",
    "Watch5,3": "Apple Watch Series 5 (40mm, LTE)",
    "Watch5,4": "Apple Watch Series 5 (44mm, LTE)",
    # Mac (Apple silicon)
    "MacBookAir10,1": "MacBook Air (M1, 2020)",
    "MacBookPro17,1": "MacBook Pro (13-inch, M1, 2020)",
    "Macmini9,1": "Mac mini (M1, 2020)",
    "iMac21,1": "iMac (24-inch, M1, 2021)",
    "iMac21,2": "iMac (24-inch, M1, 2021)",
    "MacBookPro18,1": "MacBook Pro (16-inch, 2021)",
    "MacBookPro18,2": "MacBook Pro (16-inch, 2021)",
    "MacBookPro18,3": "MacBook Pro (14-inch, 2021)",
    "MacBookPro18,4": "MacBook Pro (14-inch, 2021)",
    "Mac13,1": "Mac Studio (M1 Max)",
    "Mac13,2": "Mac Studio (M1 Ultra)",
    "Mac14,2": "MacBook Air (M2, 2022)",
    "Mac14,3": "Mac mini (M2, 2023)",
    "Mac14,5": "MacBook Pro (14-inch, M2 Max, 2023)",
    "Mac14,6": "MacBook Pro (16-inch, M2 Max, 2023)",
    "Mac14,7": "MacBook Pro (13-inch, M2, 2022)",
    "Mac14,8": "Mac Pro (2023)",
    "Mac14,9": "MacBook Pro (14-inch, M2 Pro, 2023)",
    "Mac14,10": "MacBook Pro (16-inch, M2 Pro, 2023)",
    "Mac14,12": "Mac mini (M2 Pro, 2023)",
    "Mac14,13": "Mac Studio (M2 Max, 2023)",
    "Mac14,14": "Mac Studio (M2 Ultra, 2023)",
    "Mac14,15": "MacBook Air (15-inch, M2, 2023)",
}

# An Apple product identifier looks like "iPhone15,2" / "AudioAccessory5,1".
_APPLE_ID = re.compile(
    r"^(iPhone|iPad|iPod|Watch|AppleTV|AudioAccessory|MacBookPro|MacBookAir|"
    r"Macmini|MacPro|iMac|Mac)\d+,\d+$")


def apple_name(code):
    """Map an Apple model identifier to its marketing name, or '' if unknown."""
    if not code:
        return ""
    return APPLE_MODELS.get(code.strip(), "")


def model_label(code):
    """A display label for a raw mDNS model code: the marketing name when known,
    else the raw Apple identifier (never guessed), else ''."""
    code = (code or "").strip()
    if not code:
        return ""
    name = apple_name(code)
    if name:
        return name
    if _APPLE_ID.match(code):
        return f"Apple device ({code})"
    return ""


def device_label(host):
    """The single best human label for a host, most specific first:

    model (marketing name / raw Apple id) -> a device type from fingerprinting
    -> the OUI vendor -> 'randomized MAC' -> 'unknown device'."""
    lbl = model_label(getattr(host, "model", ""))
    if lbl:
        return lbl
    # a device type contributed by fingerprint.DEVICE_HINTS (e.g. "Smart TV ...")
    for label in getattr(host, "labels", []) or []:
        low = label.lower()
        if low.endswith("?") or low.startswith("rtsp:"):
            continue
        if any(k in low for k in (
                "camera", "chromecast", "airplay", "speaker", "roku", "printer",
                "tv", "renderer", "dlna", "homekit", "iot", "tuya", "router",
                "gateway")):
            return label
    vendor = (getattr(host, "vendor", "") or "").strip()
    if vendor and vendor != "(randomized MAC)":
        return vendor
    if vendor == "(randomized MAC)":
        return "randomized MAC"
    return "unknown device"
