"""Consolidated security assessment — findings, severity, recommendations.

Turns the raw inventory (Phases 1-3, plus optional Phase 5/6 results) into an
opinionated report a person can act on or keep: each finding has a severity and a
concrete fix. The rules are grounded only in what the toolkit actually observes,
so nothing is invented.

Renders to Markdown and to a standalone, self-contained HTML page.
"""

import html
import time

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_COLOR = {
    "critical": "#ff4d6d", "high": "#ff8c42", "medium": "#ffcf4d",
    "low": "#19e3ff", "info": "#7a8aa0",
}


def _is_camera(labels):
    return any("camera" in l.lower() for l in labels)


def _has_label(labels, needle):
    return any(needle.lower() in l.lower() for l in labels)


def _finding(sev, ip, title, detail, rec):
    return {"severity": sev, "ip": ip, "title": title, "detail": detail,
            "recommendation": rec}


# web-management ports worth flagging if exposed
_WEB_PORTS = (80, 81, 8080, 8000)
_RTSP_PORTS = (554, 8554)


def assess(hosts, *, audit_results=None, egress_results=None):
    """Build (findings, summary) from hosts and optional Phase 5/6 results.

    audit_results: {ip: verdict} from audit_camera (e.g. 'open-no-auth').
    egress_results: {ip: bool} True when the camera was seen talking to a public
    IP. Both only ever *raise* severity; absence is not 'safe'."""
    audit_results = audit_results or {}
    egress_results = egress_results or {}
    findings = []
    cameras = []

    for h in hosts:
        labels = h.labels
        if not _is_camera(labels):
            if h.vendor and "randomized" in h.vendor.lower():
                findings.append(_finding(
                    "info", h.ip, "Randomized MAC address",
                    "This host uses a privacy/randomized MAC; vendor is hidden.",
                    "Expected on phones/laptops; investigate only if unexpected."))
            continue

        cameras.append(h)
        open_ports = h.open_ports

        # Phase 5 result wins: a camera viewable without/with default creds.
        verdict = audit_results.get(h.ip)
        if verdict in ("open-no-auth", "open"):
            findings.append(_finding(
                "critical", h.ip, "Camera stream open with NO credentials",
                f"RTSP responded with an openable stream ({verdict}).",
                "Set a strong password immediately and disable anonymous RTSP; "
                "until then anyone on the network can watch it."))
        elif verdict == "default-credentials":
            findings.append(_finding(
                "critical", h.ip, "Camera open with factory default credentials",
                "A built-in default username/password opened the stream.",
                "Change the password now; default creds are public knowledge."))

        if any(p in open_ports for p in _RTSP_PORTS):
            findings.append(_finding(
                "medium", h.ip, "RTSP reachable on the LAN",
                "The camera serves RTSP (554/8554) to anyone on the network.",
                "Require a strong password, and move cameras to a separate "
                "VLAN/guest SSID so a guest device can't reach them."))

        if _has_label(labels, "Yoosee/Gwell"):
            public = egress_results.get(h.ip)
            sev = "high" if public else "medium"
            tail = (" Confirmed talking to a public IP." if public
                    else " Verify with the `egress` command.")
            findings.append(_finding(
                sev, h.ip, "Proprietary cloud (P2P) camera",
                "Yoosee/Gwell firmware streams via a proprietary P2P service to "
                "an overseas cloud, invisible to ONVIF/SSDP." + tail,
                "If you don't need remote viewing, disable cloud/P2P in the app; "
                "otherwise isolate the camera and keep its firmware updated."))

        for brand in ("Dahua", "Hikvision", "Xiongmai", "Reolink", "Uniview"):
            if _has_label(labels, brand):
                findings.append(_finding(
                    "low", h.ip, f"{brand} camera/DVR identified",
                    f"Fingerprinted as {brand} (port/banner/path).",
                    "Keep firmware current, change default credentials, and don't "
                    "port-forward it to the internet."))
                break

        if any(p in open_ports for p in _WEB_PORTS):
            findings.append(_finding(
                "low", h.ip, "Web management interface exposed",
                "A camera web UI port is open on the LAN.",
                "Use a strong admin password and never expose it to the WAN."))

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["ip"]))

    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    summary = {
        "hosts": len(hosts),
        "cameras": len(cameras),
        "findings": len(findings),
        "by_severity": counts,
    }
    return findings, summary


def to_markdown(scope, hosts, findings, summary):
    """Render the assessment as Markdown."""
    ts = time.strftime("%Y-%m-%d %H:%M")
    out = [f"# Network security assessment", "",
           f"- Scope: `{scope}`", f"- Generated: {ts}",
           f"- Hosts: {summary['hosts']}  |  Cameras: {summary['cameras']}  |  "
           f"Findings: {summary['findings']}", ""]
    bs = summary["by_severity"]
    out.append("Severity: " + ", ".join(
        f"{s} {bs.get(s, 0)}" for s in SEVERITY_ORDER) + "")
    out.append("")
    if not findings:
        out.append("No findings. (Absence of findings is not proof of safety.)")
    for f in findings:
        out.append(f"## [{f['severity'].upper()}] {f['title']} — `{f['ip']}`")
        out.append(f["detail"])
        out.append(f"**Fix:** {f['recommendation']}")
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def to_html(scope, hosts, findings, summary):
    """Render the assessment as a standalone, self-contained HTML page."""
    ts = time.strftime("%Y-%m-%d %H:%M")
    e = html.escape
    bs = summary["by_severity"]
    chips = "".join(
        f'<span class="chip" style="border-color:{SEVERITY_COLOR[s]};'
        f'color:{SEVERITY_COLOR[s]}">{s} {bs.get(s, 0)}</span>'
        for s in SEVERITY_ORDER)
    cards = []
    for f in findings:
        col = SEVERITY_COLOR.get(f["severity"], "#7a8aa0")
        cards.append(
            f'<div class="card" style="border-left-color:{col}">'
            f'<div class="sev" style="color:{col}">{e(f["severity"].upper())}</div>'
            f'<h3>{e(f["title"])} <span class="ip">{e(f["ip"])}</span></h3>'
            f'<p>{e(f["detail"])}</p>'
            f'<p class="fix"><b>Fix:</b> {e(f["recommendation"])}</p></div>')
    body = "".join(cards) or '<p class="none">No findings. (Absence of findings ' \
                             'is not proof of safety.)</p>'
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network security assessment</title>
<style>
 body{{background:#05080f;color:#cfe9f2;font-family:"Segoe UI",system-ui,sans-serif;
   margin:0;padding:28px;line-height:1.5}}
 h1{{color:#19e3ff;letter-spacing:2px;margin:0 0 4px}}
 .meta{{color:#7a8aa0;font-size:13px;margin-bottom:14px}}
 .chips{{margin:12px 0 22px}}
 .chip{{display:inline-block;border:1px solid;border-radius:3px;padding:3px 9px;
   margin-right:7px;font-size:12px;text-transform:uppercase;letter-spacing:1px}}
 .card{{background:#0a1120;border:1px solid #16314a;border-left-width:4px;
   border-radius:5px;padding:12px 16px;margin:12px 0}}
 .card h3{{margin:4px 0 6px;color:#e8f6fb;font-size:16px}}
 .sev{{font-size:11px;letter-spacing:2px;font-weight:700}}
 .ip{{color:#7a8aa0;font-family:Consolas,monospace;font-size:13px;font-weight:400}}
 .fix{{color:#9fd8c0}}
 .none{{color:#7a8aa0}}
 footer{{color:#44586e;font-size:11px;margin-top:24px;border-top:1px solid #16314a;
   padding-top:10px}}
</style></head><body>
<h1>Network security assessment</h1>
<div class="meta">Scope <code>{e(scope)}</code> &middot; {e(ts)} &middot;
 {summary['hosts']} hosts, {summary['cameras']} cameras,
 {summary['findings']} findings</div>
<div class="chips">{chips}</div>
{body}
<footer>Generated by wifi-recon-audit. Authorized networks only. Absence of
 findings is not proof of safety.</footer>
</body></html>
"""
