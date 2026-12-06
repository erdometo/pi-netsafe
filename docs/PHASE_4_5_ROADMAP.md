# Phase 4 & Phase 5 Execution Roadmap

Ready-to-run blueprint for starting a fresh Antigravity conversation in this workspace once a VPS is provisioned.

---

## Phase 4: Frankfurt VPS + 5-Domain Hosting + WireGuard + `100+ Mbps` Smart DNS

### Step 4.1 — Provision the VPS
- **Provider Options:**
  - **DigitalOcean** (using remaining account credits first — e.g., Frankfurt `fra1`, Ubuntu 24.04 LTS, Basic Droplet \$4–\$6/mo), **or**
  - **Oracle Cloud Always Free** (Frankfurt `eu-frankfurt-1`, Ampere A1 ARM or AMD Micro, Ubuntu 24.04 LTS, \$0/mo).
- **Why Frankfurt:** Measured **`38.3 ms`** latency from the Turkcell Superonline home connection.
- **Initial Hardening:** SSH key auth, UFW/firewall allowing `TCP 22`, `TCP 80`, `TCP 443`, `UDP 443` (HTTP/3), `UDP 51820` (WireGuard), and `UDP 3478` (optional `derper` STUN).

### Step 4.2 — Migrate the 5 Web App Domains off Firebase Hosting (`Caddy`)
1. Install **Caddy** on the VPS (automatic Let's Encrypt TLS + HTTP/3 out of the box).
2. Point the 5 domains' `A` records to the VPS public IPv4 (if using Cloudflare DNS, set to **DNS Only / grey cloud** or **Full (Strict)** SSL).
3. Configure `/etc/caddy/Caddyfile` blocks for each of the 5 domains (static `root * /var/www/<domain>` + `file_server` and/or `reverse_proxy` for backend containers/Node/Python services).

### Step 4.3 — High-Speed VPN & Anti-DPI Hub on the VPS
1. **Tailscale Exit Node (1-Tap Geo-Unblock on Phone & PC):**
   - Install Tailscale on the VPS and run:
     ```bash
     tailscale up --advertise-exit-node --hostname=vps-fra
     ```
   - Approve **Exit Node** in Tailscale Admin Console -> gives 1-tap `100+ Mbps` Frankfurt IP on 4G/5G and PC while keeping home Pi-hole DNS (`100.64.0.10`) active.
2. **Kernel WireGuard (or AmneziaWG) Hub (`wg0`, `10.66.66.0/24`):**
   - Set up `/etc/wireguard/wg0.conf` on VPS (`10.66.66.1/24`, `ListenPort = 51820`).
   - Connect Pi Zero (`10.66.66.2/32`, `PersistentKeepalive = 25` — note `/usr/local/sbin/pihole-dns-fw.sh` already allows `wg0 10.66.66.0/24` on port `53`!).
   - Generate QR code + split-tunnel configs for `MyPhone` (`10.66.66.3/32`) and `MY-PC` (`10.66.66.4/32`).
   - *Superonline Fallback:* If Turkcell Superonline throttles raw WireGuard UDP handshakes to the VPS IP, switch the tunnel to **AmneziaWG** (junk-packet obfuscation) or **Sing-box (`VLESS-Reality`)**.
3. **Upgrade Home `auto-dpi` from `~5 Mbps` to `100+ Mbps` (+ IP Geo-Unblocking):**
   - Run a firewall-restricted SNI proxy on the VPS (accepting `:443`/`:80` only from your home WAN IP / WireGuard `10.66.66.2` — note if Caddy already binds `:80/:443` on the VPS's single public IPv4, either route Pi Zero's `auto-dpi` upstream over the **`wg0` tunnel (`10.66.66.1`)** or use Caddy `layer4` SNI routing so your 5 public websites and SNI proxy share `:443` cleanly!).
   - Update `/opt/auto-dpi/config.json` on the Pi Zero: `"upstream_sni_proxy": "<VPS_OR_WG_IP>"` and restart `auto-dpi`.
4. *(Optional)* **Private Tailscale `derper` Relay:**
   - Run `derper --verify-clients` on e.g. `derp.<yourdomain>` (`DERPPort: 3443` + `UDP :3478` STUN) and add Region `900` in Tailscale ACL `derpMap`.

---

## Phase 5: Side-by-Side Benchmarks & Final Comparison

Run standardized measurements from both **Home Wi-Fi** and **4G/5G Cellular**:
1. **Ping & Handshake Latency (`ms`):** Direct LAN vs Tailscale P2P vs Kernel WireGuard VPS vs Cloudflare Tunnel.
2. **DNS Resolution Latency (`p50` / `p95`):** Warm cache, ad-blocked (`0.0.0.0`), and cold Unbound DNSSEC across Tailscale vs WireGuard.
3. **Throughput (`Mbps`):** Direct `Zapret` vs `auto-dpi` (local vs VPS) vs Tailscale VPS Exit Node vs Kernel WireGuard VPS.
4. **Emergency Wake-on-LAN Reliability:** Compare waking `MY-PC` via `https://sentinel.example.com` (Cloudflare Access) vs Tailscale (`http://pizero:8080`) vs WireGuard.
