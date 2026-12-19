"""Turn assessment findings into a prioritized remediation plan.

A thin layer over `assessment`: it de-duplicates the per-finding fixes, orders
them by severity (the device-specific, urgent ones first), and appends a baseline
checklist of router/IoT steps worth doing regardless. Pure and testable.
"""

from .assessment import SEVERITY_ORDER

# Baseline steps that apply to almost any home network with cameras, shown after
# the finding-driven actions. Kept generic; the Hitron specifics live in
# HARDENING.md.
BASELINE_STEPS = [
    "Change every camera's default password to a long, unique one.",
    "Put cameras and IoT on a separate guest SSID / VLAN, isolated from your "
    "PCs and phones.",
    "Turn off UPnP and WPS on the router so nothing auto-opens WAN ports.",
    "Never port-forward a camera or DVR to the internet; use the vendor app's "
    "relay or a VPN for remote viewing.",
    "Disable cloud/P2P in the camera app if you don't need remote viewing.",
    "Keep router and camera firmware up to date.",
]


def action_plan(findings):
    """Prioritized, de-duplicated remediation items from assessment findings.

    Each item: {severity, ip, action, why}. Same fix text appears once (the
    highest-severity occurrence wins), ordered by severity then IP."""
    best = {}
    for f in findings:
        action = f["recommendation"]
        rank = SEVERITY_ORDER.get(f["severity"], 9)
        cur = best.get(action)
        if cur is None or rank < cur["_rank"]:
            best[action] = {"severity": f["severity"], "ip": f["ip"],
                            "action": action, "why": f["title"], "_rank": rank}
    items = sorted(best.values(), key=lambda x: (x["_rank"], x["ip"]))
    for it in items:
        it.pop("_rank", None)
    return items


def to_markdown(scope, items, summary):
    """Render the remediation plan as a Markdown checklist."""
    out = ["# Hardening plan", "", f"- Scope: `{scope}`",
           f"- Cameras: {summary.get('cameras', 0)}  |  "
           f"Findings: {summary.get('findings', 0)}", ""]
    if items:
        out.append("## Do these first (from what was found)")
        out.append("")
        for it in items:
            out.append(f"- [ ] **[{it['severity'].upper()}]** `{it['ip']}` — "
                       f"{it['action']}  _(why: {it['why']})_")
        out.append("")
    else:
        out.append("No specific findings — do the baseline below anyway.")
        out.append("")
    out.append("## Baseline (do regardless)")
    out.append("")
    for step in BASELINE_STEPS:
        out.append(f"- [ ] {step}")
    out.append("")
    out.append("See `HARDENING.md` for the full guide, including Hitron routers.")
    return "\n".join(out).rstrip() + "\n"
