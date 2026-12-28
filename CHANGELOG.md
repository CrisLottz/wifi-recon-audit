# Changelog

Versions are `MAJOR.MINOR.PATCH`, newest first. The number is the one in `pyproject.toml`. The commits hold the detail.

## Unreleased

- The README opens with the project's logo, badges and links.
- The logo and the social preview card have a style of their own: a green phosphor radar (#50).

## 0.1.0 — 2026-12-19

- **Inventory:** host discovery behind an authorization gate, and device types by SSDP/UPnP and mDNS. A device can be asked directly when multicast is blocked (#43, #45), and each one shows its model or vendor (#39).
- **Cameras:** found by their ports and ONVIF (#1), with Yoosee/Gwell models recognised (#5, #6, #11) and wider fingerprints by RTSP banner and vendor paths (#19).
- **Audit of your own cameras:** open streams and default credentials over RTSP (#7), with an optional proof frame (#13).
- **Signal meter:** live RSSI to locate a device by walking around (#12).
- **Cloud egress:** where a camera phones home (#21).
- **Watch mode:** periodic rescans compared with a saved baseline (#23).
- **Reports:** a security assessment in Markdown and HTML (#25), and a hardening plan with its guide (#31).
- **Local GUI:** every action by button (#15), a camera view (#17), live progress (#27), the network map (#29) and a terminal pane (#37).
- **Packaging:** the `all` extra, Raspberry Pi and headless docs, and a systemd service (#33).
- **README:** a screenshot (#35) and a demo with narrated videos in English and Spanish (#41).
