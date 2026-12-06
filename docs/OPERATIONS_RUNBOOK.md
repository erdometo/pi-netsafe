# Operations & Maintenance Runbook

Quick reference for ports, services, common checks, troubleshooting, and future hardware upgrades on **`192.168.1.9` (`pizero`)**.

---

## 1. Active Services & Port Map on Pi Zero

| Service (`systemd`) | Ports / Interface | Role & Config Location |
|---|---|---|
| `pihole-FTL.service` | `0.0.0.0:53` (DNS), `0.0.0.0:67` (DHCP), `127.0.0.1:8088` / `:8443` (Web) | DNS sinkhole + LAN DHCP server (`/etc/pihole/pihole.toml`, `/etc/systemd/system/pihole-FTL.service.d/99-always-restart.conf`) |
| `unbound.service` | `127.0.0.1:5335` | Recursive DNSSEC resolver (`/etc/unbound/unbound.conf.d/pi.conf`) |
| `auto-dpi.service` | `0.0.0.0:5336` (DNS shim), `0.0.0.0:80` & `:443` (SNI/HTTP Proxy) | Dynamic DPI block detector + transparent SNI proxy (`/opt/auto-dpi/auto_dpi.py`, `config.json`, `blocked_domains.json`) |
| `zapret-gateway.service` | `NFQUEUE 200` (`mangle POSTROUTING` TCP `80,443` pkts `1..6`) | `nfqws` `multidisorder` TLS SNI desync (`/opt/zapret/gateway.sh`) |
| `pihole-dns-fw.service` | `iptables` `PIHOLE_DNS`, `PIHOLE_DNS6`, `nat AUTODPI_DNS` | Restricts `:53`/`:5336` to LAN/VPN and exempts `192.168.1.6` from Auto-DPI (`/usr/local/sbin/pihole-dns-fw.sh`) |
| `tailscaled.service` | `UDP :41641`, `tailscale0` (`100.64.0.10`) | Mesh VPN + Subnet Router (`192.168.1.0/24`) (`/etc/systemd/system/tailscaled.service`) |
| `cloudflared.service` | Outbound `QUIC/TCP :7844`, `127.0.0.1:20241` (metrics) | Cloudflare Tunnel `pizero` -> `sentinel.example.com` (`/etc/systemd/system/cloudflared.service`, `/etc/cloudflared/token`) |
| `pi-agent.service` | `0.0.0.0:8080` | Sentinel AI Dashboard + MQTT Automation + Wake-on-LAN (`/opt/pi-agent/agent_server.py`, `pi_agent.db`) |
| `mosquitto.service` | `127.0.0.1:1883` | Local MQTT broker for WoL (`home/pc/wake`) and heartbeat rules |

---

## 2. Common Health & Diagnostic Commands

Run via SSH on `192.168.1.9`:

```bash
# Check all core services at once
systemctl is-active pihole-FTL unbound auto-dpi zapret-gateway pihole-dns-fw tailscaled cloudflared pi-agent mosquitto

# Check RAM, ZRAM, CPU temp, and throttling (must be 0x0)
free -m && vcgencmd measure_temp && vcgencmd get_throttled

# View auto-detected DPI-blocked domains
cat /opt/auto-dpi/blocked_domains.json
journalctl -u auto-dpi -n 30 --no-pager

# Check Cloudflare Tunnel & Tailscale health
curl -s http://127.0.0.1:20241/ready
tailscale status

# View active Pi-hole DHCP leases
cat /etc/pihole/dhcp.leases
```

### Managing Auto-DPI Domains
- **Remove a domain from Auto-DPI redirect:** Edit `/opt/auto-dpi/blocked_domains.json`, remove the key, and run `systemctl restart auto-dpi`.
- **Add another PC/device to bypass Auto-DPI (use direct real IPs while keeping Pi-hole ad-blocking):**
  Add `iptables -t nat -I AUTODPI_DNS 1 -s <DEVICE_IP> -j RETURN` in `/usr/local/sbin/pihole-dns-fw.sh` and re-run `/usr/local/sbin/pihole-dns-fw.sh`.

---

## 3. Daily Habits & Client Tips

1. **Windows PC (`MY-PC`, `192.168.1.6`):**
   - Keep **Tailscale `Use Tailscale subnets` OFF** (`tailscale set --accept-routes=false`) while at home so LAN traffic (like Android Wireless Debugging to `192.168.1.13`) goes 1-hop over Wi-Fi (`3 ms`) instead of hairpinning through the Pi Zero. Toggle it ON only when away from home if you need `192.168.1.x` access.
2. **Android Phones on Home Wi-Fi:**
   - Keep **Settings -> More connectivity options -> Private DNS = `Off`** and **Chrome -> Use secure DNS = `Off`** so the phone uses `192.168.1.9` (Pi-hole + Auto-DPI).
3. **Updating `cloudflared` or `tailscaled` in the Future:**
   - Never use `apt` or built-in auto-updaters on the Pi Zero (`armv6l`). Cross-compile with `GOOS=linux GOARCH=arm GOARM=6 CGO_ENABLED=0` on Windows and replace `/usr/local/bin/cloudflared` or `/usr/local/sbin/tailscaled`.

---

## 4. Checklist When Upgrading USB Ethernet to `RTL8153` Gigabit (e.g., TP-Link UE300)

When replacing the `12 Mbps` `CoreChip SR9700` dongle with a `Realtek RTL8153` USB 3.0 Gigabit dongle (+ Micro-USB OTG adapter):
1. Plug in the new adapter and check `lsusb` + `cat /sys/bus/usb/devices/1-1/speed` (verify **`480`** instead of `12`).
2. Check the new `eth0` MAC address (`ip link show eth0`) and update the `pizero` MAC line in `/etc/pihole/pihole.toml` (`[dhcp] hosts`).
3. Edit `/etc/sysctl.d/99-pi-2026.conf`: comment out `net.ipv4.tcp_rmem = 4096 12288 16384` (replace with `4096 131072 4194304`) and run `sysctl --system` to unlock **`~140–200 Mbps`** throughput!
