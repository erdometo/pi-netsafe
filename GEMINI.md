# Workspace Context for Antigravity (`pizero-home-infra`)

This workspace tracks the home network, DNS/DHCP, anti-DPI, remote access, and upcoming VPS infrastructure centered around a **Raspberry Pi Zero Rev 1.3** behind **Turkcell Superonline IPv4-only CGNAT** in Turkey.

## Critical Hardware & Environment Constraints (Read First!)
1. **CPU Architecture (`armv6l` — BCM2835 single-core `1.1 GHz`, `475 MB` usable RAM + `255 MB` ZRAM):**
   - Official Linux `armhf` binaries from upstream projects (Tailscale, Cloudflared, etc.) frequently target ARMv7 (`GOARM=7`) and crash with `Illegal instruction` on Pi Zero.
   - **Always cross-compile Go binaries on Windows (`C:\Program Files\Go\bin\go.exe`) with `GOOS=linux GOARCH=arm GOARM=6 CGO_ENABLED=0 -ldflags="-s -w"`** and pass `--no-autoupdate` where supported (e.g., `cloudflared`).
2. **Current USB Ethernet Adapter (`0fe6:9700 CoreChip SR9700 / DM9601`):**
   - Despite reporting `"USB 2.0 10/100M"`, it negotiates on USB at **`12 Mbps` (`USB 1.1` Full-Speed)** (`~4.5–5.1 Mbps` real TCP ceiling) with a tiny ~16 KB hardware FIFO, even though the Pi Zero's OTG controller (`usb1`) is real `480 Mbps` USB 2.0.
   - `/etc/sysctl.d/99-pi-2026.conf` intentionally caps `net.ipv4.tcp_rmem = 4096 12288 16384` so transfers never starve DNS/ICMP. *(Remove this cap if the user upgrades to a Realtek `RTL8153` Gigabit USB dongle like TP-Link UE300.)*
   - **Never route bulk PC traffic (`192.168.1.6`) through the Pi Zero.**
3. **SSH Server on Pi Zero (`192.168.1.9`):**
   - Runs **Dropbear** (no SFTP subsystem, ~16 KB command-line argument limit). When deploying files over SSH via Paramiko/SSH, stream file content via `stdin` (`cat > /path/to/file`) rather than `open_sftp()`.
4. **Pi-hole v6 (`pihole-FTL`):**
   - `pihole-FTL --config` CLI calls are slow on single-core ARMv6 when carrying a `2.24M`-domain gravity DB; inspect `/etc/pihole/pihole.toml` directly when reading, and avoid sending `SIGHUP` (`killall -HUP pihole-FTL` exits `pihole-FTL -f`; `99-always-restart.conf` is installed as a safety net).

## Network & Host Map
- **ISP & Router:** Turkcell Superonline IPv4-only CGNAT; router is **`ZTE H3600 V9`** at **`192.168.1.1`** (DHCP **disabled** on ZTE).
- **Pi Zero (`pizero` / `pi.hole` / `pi.local`):**
  - LAN Static IP: **`192.168.1.9/24`** (`MAC 00:11:22:33:44:77`)
  - Tailscale IP: **`100.64.0.10`** (`pizero.tailnet-xxxx.ts.net`, Subnet Router for `192.168.1.0/24`, `--accept-dns=false`, `KeyExpiry: None`)
  - Cloudflare Tunnel: **`pizero`** (`5851ba9c-4975-41ff-8ea2-42906d11c9eb`) -> `https://sentinel.example.com` -> `http://127.0.0.1:8080` (protected by Cloudflare Zero Trust Access Email OTP)
- **Pinned Static DHCP Clients (served by Pi-hole DHCP `:67`, pool `.50`–`.240`, Gateway `192.168.1.1`):**
  - **`MY-PC` (Windows PC):** `00:11:22:33:44:66` -> **`192.168.1.6`** | Tailscale **`100.64.0.20`** (`--accept-routes=false` at home to avoid LAN hairpinning; exempted in `AUTODPI_DNS` so PC gets Pi-hole ad-blocking + real IPs for local Windows `Zapret`)
  - **`MyPhone` (Redmi Note 12 Pro 5G):** `00:11:22:33:44:88` -> **`192.168.1.13`** | Tailscale **`100.64.0.30`** (Private DNS & Chrome Secure DNS OFF so phone uses `auto-dpi` + Pi-hole)

## Next Planned Work
See [`docs/PHASE_4_5_ROADMAP.md`](./docs/PHASE_4_5_ROADMAP.md) for **Phase 4 (VPS + 5 Domains on Caddy + Kernel WireGuard/AmneziaWG + `upstream_sni_proxy` upgrade)** and **Phase 5 (Benchmarks)**.
