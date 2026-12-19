# Hardening your home network & cameras

A practical, router-agnostic checklist for the problems this toolkit finds. Run
`python -m wifirecon harden` for a plan tailored to *your* scan; this file is the
full reasoning behind it.

> Only change settings on equipment you own or are authorized to manage.

## 1. Cameras first

- **Change the default password.** Factory credentials (admin / blank, admin /
  123456, …) are public knowledge; the `audit` phase tries them for a reason. Use
  a long, unique password per camera.
- **Disable anonymous RTSP/ONVIF** if the app allows it, or at least require a
  password. A camera that streams on `rtsp://<ip>:554/...` with no auth is
  viewable by anyone on the LAN.
- **Decide about the cloud.** Cheap cameras (Yoosee/Gwell and similar) stream via
  a proprietary P2P service to an overseas cloud — convenient, but your video
  leaves the house. If you don't need remote viewing, turn cloud/P2P **off** in
  the app. If you do, accept that the vendor's servers can reach the stream.
- **Update firmware** when the app offers it.

## 2. Segment them

- Put cameras and other IoT on a **separate guest SSID or VLAN**, isolated from
  your PCs and phones. Then a compromised camera (or a guest's laptop) can't
  reach your computers, and vice-versa.
- Enable **AP/client isolation** on that network so devices on it can't talk to
  each other either.

## 3. Close the doors on the router

- **Turn off UPnP.** It lets any device punch holes in your firewall
  automatically — exactly how a camera quietly exposes itself to the internet.
- **Turn off WPS.** Its PIN is brute-forceable.
- **Never port-forward** a camera, DVR or NVR to the WAN. For remote viewing use
  the vendor's relay, or a VPN into your home network.
- **Use WPA2/WPA3** with a strong Wi-Fi password, and change the router's own
  admin password from the default.

## 4. Keep watching

- Run `python -m wifirecon watch` to get alerted when a new device or a new
  camera appears on the network.
- Run `python -m wifirecon egress --target <camera-ip>` to see where a camera
  sends data (put the PC in the traffic path first — see the egress docs).

## Hitron routers (common with many ISPs)

Wording varies by firmware, but look for:

- **Basic → Gateway Function / UPnP** → disable UPnP.
- **Wireless → Guest Network** → enable a separate SSID for cameras/IoT.
- **Wireless → WPS** → disable.
- **Firewall / Port Forwarding** → remove any rule pointing at a camera.
- **Admin → change the default web-UI password.**
- Some ISP-locked Hitron units hide these; if so, ask your ISP to enable the
  guest network, or add your own router behind it for the IoT segment.

Absence of findings is not proof of safety — it only means these checks didn't
flag anything.
