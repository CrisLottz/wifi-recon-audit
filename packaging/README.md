# Packaging & headless deployment

## Install as a command

```bash
pip install .            # core (stdlib only) — the `wifirecon` command
pip install ".[active]"  # + scapy for active ARP sweep / RSSI / egress
pip install ".[grab]"    # + OpenCV for proof-frame grab and VIEW CAM
pip install ".[all]"     # everything
```

After install, `wifirecon --help` works from anywhere.

## Raspberry Pi / headless

1. System deps for packet capture (scapy uses libpcap):
   ```bash
   sudo apt update && sudo apt install -y libpcap0.8 python3-pip
   ```
2. Install the toolkit:
   ```bash
   pip install --user ".[all]"
   ```
3. (Optional) run continuous watch as a service — see
   `wifirecon-watch.service`:
   ```bash
   sudo cp packaging/wifirecon-watch.service /etc/systemd/system/
   # edit User / --subnet / ExecStart path first
   sudo systemctl daemon-reload
   sudo systemctl enable --now wifirecon-watch
   journalctl -u wifirecon-watch -f      # watch the alerts
   ```

The unit grants `CAP_NET_RAW`/`CAP_NET_ADMIN` so capture works without running as
root. Use `-y` (auto-authorize) only on a network you own.

## Notes

- Capture features (active discovery, `rssi`, `egress`) need libpcap/Npcap and
  usually elevated privileges; everything else (passive `discover`, `cameras`,
  `yoosee` active probe, `audit`, `assess`, `harden`, the GUI) runs unprivileged.
- The GUI (`wifirecon gui`) binds `127.0.0.1` only; to reach it from another
  machine, tunnel over SSH (`ssh -L 8000:127.0.0.1:8000 pi@host`) rather than
  exposing the port.
