# Operations & Maintenance Runbook

Quick reference for ports, services, common checks, troubleshooting, and future hardware upgrades on **`192.168.1.9` (`pizero`)**.

---

## 1. Active Services & Port Map on Pi Zero

| Service (`systemd`) | Ports / Interface | Role & Config Location |
|---|---|---|
| `pihole-FTL.service` | `0.0.0.0:53` (DNS), `0.0.0.0:67` (DHCP), `127.0.0.1:8088` / `:8443` (Web) | DNS sinkhole + LAN DHCP server (`/etc/pihole/pihole.toml`, `/etc/systemd/system/pihole-FTL.service.d/99-always-restart.conf`) |
| `unbound.service` | `127.0.0.1:5335` | Recursive DNSSEC resolver (`/etc/unbound/unbound.conf.d/pi.conf`) |
| `auto-dpi.service` | `0.0.0.0:5336` (DNS shim) | Dynamic DPI block detector (`/opt/auto-dpi/auto_dpi.py`, `config.json`, `blocked_domains.json`) — runs DNS-only when `sni-splice` is present |
| `sni-splice.service` | `0.0.0.0:80` & `:443` (SNI/HTTP Proxy) | `13.9 KB` zero-copy C `splice(2)` proxy (`256 KB` kernel pipe, `1.8 MB` RAM) (`/opt/auto-dpi/sni_splice`) |
| `zapret-gateway.service` | `NFQUEUE 200` (`mangle POSTROUTING` TCP `80,443` pkts `1..6`) | `nfqws` `multidisorder` TLS SNI desync + `--hostlist-auto` (`/opt/zapret/gateway.sh`) |
| `pihole-dns-fw.service` | `iptables` `PIHOLE_DNS`, `PIHOLE_DNS6`, `nat AUTODPI_DNS`, `raw CT --notrack` | Restricts `:53`/`:5336` to LAN/VPN, manages per-device Auto-DPI exemptions, and bypasses conntrack on LAN↔Pi TCP (`/usr/local/sbin/pihole-dns-fw.sh`) |
| `wg-quick@wg0.service` | `UDP :51820`, `wg0` (`10.66.66.1/24`, `fd42:42:42::1/64`) | Kernel WireGuard VPN server (`11.8 Mbps` down / `6.9 Mbps` up, `5 ms` ping) (`/etc/wireguard/wg0.conf`) |
| `tailscaled.service` | `UDP :41641`, `tailscale0` (`100.64.0.10`) | Mesh VPN + Subnet Router (`192.168.1.0/24`) (`/etc/systemd/system/tailscaled.service`) |
| `cloudflared.service` | Outbound `QUIC/TCP :7844`, `127.0.0.1:20241` (metrics) | Cloudflare Tunnel `pizero` -> `sentinel.example.com` (`/etc/systemd/system/cloudflared.service`, `/etc/cloudflared/token`) |
| `pi-agent.service` | `0.0.0.0:8080` | Sentinel v3.0 AI Dashboard + 16-tool MCP Server + WireGuard QR + Live DNS + MQTT Automation + WoL (`/opt/pi-agent/agent_server.py`, `pi_agent.db`) |
| `mosquitto.service` | `127.0.0.1:1883` | Local MQTT broker for WoL (`home/pc/wake`) and heartbeat rules |
| `nic-tune.service` / `cpu-performance.service` | Oneshot at boot | Locks CPU governor (`performance`) and applies tuned `RTL8153` ring/coalescing settings (`/usr/local/sbin/nic-tune.sh`) |

---

## 2. Common Health & Diagnostic Commands

Run via SSH on `192.168.1.9`:

```bash
# Check all 11 core services at once
systemctl is-active pihole-FTL unbound auto-dpi sni-splice zapret-gateway pihole-dns-fw tailscaled cloudflared pi-agent mosquitto wg-quick@wg0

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

## 4. `RTL8153` Gigabit Adapter Tuning & Verification

When deploying or upgrading to a `Realtek RTL8153` USB Gigabit adapter (replacing a legacy `12 Mbps` `SR9700`):
1. Verify **`480M`** USB High-Speed and **`1000Mb/s`** Ethernet link (`lsusb -t` and `ethtool eth0 | grep Speed`).
2. Confirm no leftover forced-`100M` unit exists (`/etc/systemd/system/ethtool_force_speed.service` must be removed if present).
3. Update the Pi's MAC address in `/etc/pihole/pihole.toml` (`[dhcp] hosts`) and update your router's DHCPv6 DNS + IPv6 UDP `41641`/`51820` rules to the new link-local/global IPv6 addresses.
4. Ensure `nic-tune.service` (`rx=1024`, `rx-usecs=60000`, `txqueuelen=2000`, `eee off`), `99-pi-2026.conf` (`netdev_budget=32`, `cubic`, `tcp_autocorking=0`, `vm.min_free_kbytes=16384`), and `pihole-dns-fw.sh` (`CT --notrack`) are active — see [NETWORK_TUNING.md](NETWORK_TUNING.md) for the full `274–289 Mbps` tuning breakdown.
