<p align="center">
  <img src="docs/brand/wifi-recon-audit_logo_512.png" alt="The wifi-recon-audit logo: a striped Wi-Fi signal whose dot is an eye" width="140">
</p>

<h1 align="center">wifi-recon-audit</h1>

<p align="center">
  <b>See every device on your Wi-Fi, and what it leaves open.</b><br>
  It maps the network, identifies each device, flags the security cameras<br>
  and checks them for weak defaults. Only for networks you own or may test.
</p>

<p align="center">
  <a href="CHANGELOG.md"><img alt="Version" src="https://img.shields.io/badge/dynamic/toml?url=https%3A%2F%2Fraw.githubusercontent.com%2FCrisLottz%2Fwifi-recon-audit%2Fmain%2Fpyproject.toml&query=%24.project.version&prefix=v&label=version&style=flat-square&color=8C1D33"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/github/license/CrisLottz/wifi-recon-audit?label=license&style=flat-square&color=8C1D33"></a>
  <a href="https://www.python.org"><img alt="Python: 3.10+" src="https://img.shields.io/badge/Python-3.10%2B-8C1D33?style=flat-square"></a>
  <a href="#install"><img alt="works on: Windows | Linux | macOS" src="https://img.shields.io/badge/works%20on-Windows%20%7C%20Linux%20%7C%20macOS-8C1D33?style=flat-square"></a>
</p>

<p align="center">
  <a href="https://www.python.org"><img alt="Python" src="https://img.shields.io/badge/Python-2A2E35?style=for-the-badge&logo=python&logoColor=ECE7DC"></a>
  <a href="https://scapy.net"><img alt="Scapy" src="https://img.shields.io/badge/Scapy-2A2E35?style=for-the-badge"></a>
  <a href="https://opencv.org"><img alt="OpenCV" src="https://img.shields.io/badge/OpenCV-2A2E35?style=for-the-badge&logo=opencv&logoColor=ECE7DC"></a>
  <img alt="ONVIF · RTSP" src="https://img.shields.io/badge/ONVIF%20%C2%B7%20RTSP-2A2E35?style=for-the-badge">
  <img alt="mDNS · SSDP" src="https://img.shields.io/badge/mDNS%20%C2%B7%20SSDP-2A2E35?style=for-the-badge">
</p>

<p align="center">
  <a href="#️-authorization-and-scope">Authorization</a> ·
  <a href="#install">Install</a> ·
  <a href="#gui">GUI</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#roadmap">Roadmap</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

A portable, Python toolkit for auditing a Wi-Fi network **you own or are
explicitly authorized to assess** — map the connected devices, fingerprint
them, flag the security cameras, and check those cameras for the weak defaults
(no password, factory credentials) that expose a home to the internet.

It is built as a **template**: nothing is hard-coded to one network, so you can
clone it, point it at your own LAN, and get an instant inventory and report.

![wifi-recon-audit — the GUI scanning a network, identifying each device, and drawing the map](docs/demo.gif)

> The local GUI (`wifirecon gui`) in action: scan the network, identify every
> device — down to `iPhone 14 Pro` or `Apple TV 4K` when it announces itself over
> mDNS — and draw the map. All on fictitious demo data.
>
> **Full narrated walkthrough (~70 s):** ▶ [English](docs/demo_en.mp4) · ▶ [Español](docs/demo_es.mp4) — subtitles in the matching `.srt` next to each.

<details>
<summary>Full recon deck (still screenshot)</summary>

![The wifirecon recon deck — cyberpunk console and network map](docs/gui.png)

</details>

---

## ⚠️ Authorization and scope

This tool does active network reconnaissance and, in later phases, probes
devices. **Only run it against a network and devices that are yours, or that the
owner has given you explicit permission to test.** Scanning or accessing someone
else's network or cameras without authorization is illegal in most jurisdictions
and is not something this project supports or documents.

On first use against a given subnet the tool shows this notice and records your
acknowledgement locally (`~/.wifirecon/authorization.json`) with your username,
host and the scope you declared. A copy you hand to someone else carries **none**
of your authorization — each operator accepts responsibility for their own
network. This is deliberate: it keeps the "whose network is this" question in
front of whoever runs it.

If you share the repo, keep this section intact.

---

## Install

```bash
git clone <your-private-remote> wifi-recon-audit
cd wifi-recon-audit
python -m venv .venv
# Windows: .venv\Scripts\activate   |   Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt     # or: pip install -e ".[active]"
```

This installs the **`wifirecon`** command (via the console entry point). Extras:
`.[active]` adds scapy (ARP sweep / RSSI / egress), `.[grab]` adds OpenCV (proof
frames & VIEW CAM), `.[all]` adds both. For a **Raspberry Pi / headless** install
and a `systemd` watch service, see [`packaging/README.md`](packaging/README.md).

Passive discovery (reading the OS ARP cache) works on the standard library
alone. The **active ARP sweep** needs `scapy` plus raw-socket privileges:

- **Windows:** install [Npcap](https://npcap.com/) and run the terminal **as
  Administrator**.
- **Linux/macOS:** run with `sudo`, or grant the capability once:
  `sudo setcap cap_net_raw+ep $(readlink -f $(which python))`.

Without those, the tool automatically falls back to passive mode and tells you.

## GUI

Prefer buttons to flags? Launch the local dashboard — a cyberpunk hacker-console
(neon, scanlines, glitch, Web-Audio blips) that drives every phase:

```bash
python -m wifirecon gui
```

It serves a single page on `127.0.0.1` only (no external access), opens your
browser, and runs discover / fingerprint / cameras / audit / rssi / egress from
tiles, streaming each step live into the console as it runs (SSE). **HUNT
CAMERAS** also folds in the Yoosee/Gwell UDP sweep, so one button finds every
camera. A **NET MAP** tile draws the scan as a radial node graph — the gateway at
the center, hosts around it, cameras highlighted in red — and labels each node
with its identity: the Apple model announced over mDNS (e.g. `iPhone 14 Pro`,
`Apple TV 4K`), a device type (Chromecast, Smart TV, printer), or the OUI vendor,
falling back to `randomized MAC` / `unknown device`. The same label shows in the
**Device** column of the table.

> **What identity can and can't tell you.** The most specific signal is the model
> an Apple device announces in its mDNS `_device-info` `model=` record — that
> works even with a randomized MAC, but only when the device advertises it (Apple
> usually does; Android and most IoT do not). Modern phones randomize their MAC,
> which defeats OUI vendor lookup, so a phone with no mDNS model shows as
> `randomized MAC`. Exact marketing models are never guessed: an Apple identifier
> not in the table is shown raw (`Apple device (iPhone99,9)`).
>
> The mDNS listener binds to your primary interface, so it still works on a host
> with virtual adapters (Hyper-V, VMs) where it would otherwise pick the wrong
> one. If a scan reports `mDNS: 0 responders`, multicast is being dropped (the
> firewall on UDP 5353, or the gateway not relaying multicast between wired and
> Wi-Fi). Point the targeted lookup at the device instead:
> `wifirecon identify --target <ip>` sends a **unicast** query straight to that
> IP — the reply comes back through the firewall's stateful path, so it works
> where listening for multicast does not. Keep the phone unlocked; a locked or
> non-advertising device still answers nothing.

Below the output stream is a **real terminal** (black, at the bottom): it mirrors
the equivalent `python -m wifirecon …` command and live output of whatever button
you press, and you can type your own commands into it and watch them run. It
executes on the machine, over the same localhost-only, token-gated endpoint. The API is locked to localhost with a Host-header check and a per-launch
token, and each action still goes through the authorization gate — press
**JACK IN** to confirm the network is yours before anything runs.

**VIEW CAM** opens a live view of one of *your own* cameras: enter its IP and the
**cam pass** you set in the vendor app, and if the camera serves credentialed
RTSP (ONVIF/RTSP must be enabled on it) a refreshing snapshot appears in the
panel. The password is used server-side only; it never travels back to the page.
If the camera refuses RTSP even with the right password it is likely P2P/cloud
only, and a local view would need reverse-engineering the proprietary protocol.

## Usage

```bash
# Phase 1 — inventory the local subnet (auto-detected /24)
python -m wifirecon discover

# Scan a specific range, write a Markdown report
python -m wifirecon discover --subnet 192.168.1.0/24 -o reports/home.md

# Phase 2 — discover, then identify device types (SSDP/UPnP + mDNS)
python -m wifirecon fingerprint -o reports/home.md

# Phase 3 — find cameras by their ports + ONVIF reply (add --fingerprint for SSDP/mDNS)
python -m wifirecon cameras -o reports/home.md

# Hosts with RTSP open also get an OPTIONS fingerprint: a vendor-specific Allow
# method (e.g. Yoosee/Gwell's USER_CMD_SET) names the family and flags cameras
# that never answer ONVIF/SSDP. Skip it with --no-rtsp.

# Yoosee/Gwell cameras without the app: replay the app's UDP 8899 LAN-search probe
# and passively listen for the camera's :10167 cloud-announce beacon.
python -m wifirecon yoosee
python -m wifirecon yoosee --passive        # listen only; send nothing
python -m wifirecon yoosee --seconds 30 --json

# Phase 4 — live signal meter to physically locate a device by walking around.
# Needs a Wi-Fi adapter in monitor mode (Linux/macOS; most Windows drivers can't).
python -m wifirecon rssi --target-mac FC:23:CD:6B:8A:FB

# Phase 5 — audit ONE of YOUR cameras for open / default-credential RTSP access.
# Tries DESCRIBE with no credentials, then with factory defaults (Basic + Digest).
# By default it never SETUP/PLAYs or saves video — it proves access, not a recording.
python -m wifirecon audit --target 192.168.0.50

# Opt-in: if a path is open, save ONE proof frame to reports/ (needs OpenCV).
python -m wifirecon audit --target 192.168.0.50 --grab

# Try a known credential first (YOUR camera), then the factory defaults.
python -m wifirecon audit --target 192.168.0.50 --user admin --pass "s3cret"

# Phase 6 — where does a camera phone home, and is it encrypted?
# On a switched LAN the PC must be in the path to see WAN traffic: make it a
# Wi-Fi hotspot the camera joins, use a mirror port, or run this on the router.
python -m wifirecon egress --target 192.168.0.20 --seconds 30
python -m wifirecon egress --target 192.168.0.20 --geo   # add country/org

# Consolidated assessment — full scan, then a report with severity and fixes.
python -m wifirecon assess                              # summary to the console
python -m wifirecon assess --md report.md --html report.html

# Hardening — a prioritized fix checklist from what the scan finds.
python -m wifirecon harden                   # plan to the console
python -m wifirecon harden --md hardening.md

# Watch mode — baseline the network, then alert on anything new every 5 min.
python -m wifirecon watch --interval 300          # Ctrl-C to stop
python -m wifirecon watch --count 1               # one round (for cron)

# No privileges / no Npcap? Read the ARP table only, send no packets:
python -m wifirecon discover --passive

# JSON for piping into other tools
python -m wifirecon discover --json
```

`--yes` records authorization without the interactive prompt, for your own
unattended runs. It never widens scope on its own.

### Vendor identification (optional)

MAC-to-vendor uses a small built-in table of common camera/IoT makers. For full
coverage, download the IEEE OUI registry and point the tool at it:

```bash
# any copy of the IEEE "oui.txt"
export WIFIRECON_OUI=/path/to/oui.txt     # Windows: set WIFIRECON_OUI=...\oui.txt
```

## Roadmap

The toolkit is built in phases; each attaches as its own subcommand.

| Phase | What | Status |
|-------|------|--------|
| 1 | **Discovery** — ARP sweep / ARP-table, IP·MAC·vendor, reverse-DNS | ✅ done |
| 2 | **Fingerprinting** — SSDP/UPnP + mDNS/Bonjour → device type & friendly name | ✅ done |
| 3 | **Camera hunting** — probe RTSP/ONVIF/vendor ports, ONVIF WS-Discovery, an RTSP Allow-header fingerprint (Yoosee/Gwell `USER_CMD_SET`), the RTSP `Server:` banner, and vendor stream paths (Hikvision/Dahua/Reolink) | ✅ done |
| 3b | **Yoosee/Gwell discovery** — replay the app's UDP 8899 LAN-search probe + passive `:10167` announce-beacon listener (`yoosee` subcommand) | ✅ done |
| 4 | **RSSI proximity** — live signal meter to locate a device by walking around (`rssi` subcommand; needs monitor mode) | ✅ done |
| 5 | **Security audit** — test default RTSP paths & factory credentials (Basic/Digest) on *your* cameras, plus an opt-in proof-frame grab (`audit` / `audit --grab`) | ✅ done |
| 6 | **Cloud egress** — watch where a camera phones home and whether it's encrypted; optional country/org lookup (`egress`, `egress --geo`) | ✅ done |
| + | **Watch mode** — rescan on an interval and alert on new/gone hosts, new ports or new cameras vs a saved baseline (`watch`) | ✅ done |
| + | **Assessment report** — full scan → findings with severity + fixes, as Markdown and a standalone HTML page (`assess`) | ✅ done |
| + | **Hardening plan** — findings → a prioritized remediation checklist (`harden`); full guide in [`HARDENING.md`](HARDENING.md) | ✅ done |

Phase 5 is the point of the whole exercise: finding, on your own network, the
cameras that would let a stranger watch your house — so you can fix them (change
the password, disable cloud/P2P, segment the IoT VLAN).

## Architecture

```
wifirecon/
  consent.py     authorization gate (per-scope, per-machine record)
  net.py         subnet / interface detection (no hard-coded ranges)
  discovery.py   Phase 1: Host records from an active sweep or the ARP table
  fingerprint.py Phase 2: SSDP/UPnP + mDNS device-type identification
  cameras.py     Phase 3: camera-port scan + ONVIF WS-Discovery + RTSP fingerprint
  yoosee.py      Yoosee/Gwell UDP discovery: 8899 probe + :10167 beacon listener
  rssi.py        Phase 4: live RSSI proximity meter (monitor mode)
  audit.py       Phase 5: RTSP access & default-credential test + opt-in proof grab
  oui.py         MAC → vendor, with randomized-MAC detection
  egress.py      Phase 6: cloud-egress capture + encryption/geo classification
  watch.py       Watch mode: periodic rescan + diff against a saved baseline
  assessment.py  Findings with severity + fixes; Markdown & HTML renderers
  harden.py      Prioritized remediation plan from the findings
  report.py      Markdown / JSON output, reverse-DNS
  webgui.py      localhost web dashboard server + run_action dispatch
  gui.html       the cyberpunk single-page UI (served by webgui)
  cli.py         argparse command line
tests/           unit tests (pure logic; no network or privileges needed)
```

Design choices:

- **Standard library first.** It runs and reports with zero dependencies; scapy
  and the Phase 2–5 libraries are optional extras you add when you need them.
- **One `Host` record** flows through every phase, so later phases just add
  labels and open ports to what discovery found.
- **Reports never auto-commit.** `.gitignore` excludes `reports/` and `*.report.*`
  so you don't accidentally publish a network inventory.

## More projects

<table>
  <tr>
    <td width="33%" valign="top">
      <a href="https://github.com/CrisLottz/win10-hdd-optimizer"><img src="https://raw.githubusercontent.com/CrisLottz/win10-hdd-optimizer/main/docs/brand/win10-hdd-optimizer_social_preview.jpg" alt="win10-hdd-optimizer"></a><br>
      <a href="https://github.com/CrisLottz/win10-hdd-optimizer"><b>win10-hdd-optimizer</b></a><br>
      A script that turns off what keeps a hard drive busy on Windows 10.
    </td>
    <td width="33%" valign="top">
      <a href="https://github.com/CrisLottz/aria2-linkhook"><img src="https://raw.githubusercontent.com/CrisLottz/aria2-linkhook/main/docs/brand/aria2-linkhook_social_preview.jpg" alt="aria2-linkhook"></a><br>
      <a href="https://github.com/CrisLottz/aria2-linkhook"><b>aria2-linkhook</b></a><br>
      Paste a link to a download page in aria2 and get the real file.
    </td>
    <td width="33%" valign="top">
      <a href="https://github.com/CrisLottz/herdr-dashboard"><img src="https://raw.githubusercontent.com/CrisLottz/herdr-dashboard/main/docs/brand/herdr-dashboard_social_preview.jpg" alt="herdr-dashboard"></a><br>
      <a href="https://github.com/CrisLottz/herdr-dashboard"><b>herdr-dashboard</b></a><br>
      A Herdr plugin: your agents, dev ports, worktrees and system stats, live.
    </td>
  </tr>
</table>

## License

MIT — see [LICENSE](LICENSE).
