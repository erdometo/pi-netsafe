# 🛡️ Pi-NetSafe — Bypass ISP DPI & TCP Reset Attacks for Your Entire Home & Mobile Devices on One Raspberry Pi

![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)
![Hardware: Any Raspberry Pi (ARMv6+)](https://img.shields.io/badge/Hardware-Any%20Raspberry%20Pi%20(ARMv6%2B)-c51a4a.svg)
![RAM: <20 MB Sentinel](https://img.shields.io/badge/Sentinel%20RAM-%3C20%20MB-22c55e.svg)
![Python: 3.9+ Zero-Deps](https://img.shields.io/badge/Python-3.9%2B%20(stdlib%20only)-38bdf8.svg)
![MCP: JSON-RPC 2.0](https://img.shields.io/badge/MCP-JSON--RPC%202.0-818cf8.svg)

**Defeat ISP Deep Packet Inspection (DPI) tracking, website blocking, and TCP reset attacks across every device you own — with a single Raspberry Pi, at speeds faster than what your ISP offers out of the box.**

Browse the web **safely, privately, and without DPI intervention** using a fast, encrypted recursive DNSSEC server (`0–2 ms` cached) shared across **every device on your home LAN** and **every remote device connected via Tailscale**. By leveraging **native IPv6**, remote Tailscale connections punch straight through IPv4 CGNAT for **sub-10 ms in-country latency** and direct **peer-to-peer networking anywhere in the world** — safe, secure, and private.

> **Why Pi-NetSafe is different:**
> Most DPI-bypass setups force you to install apps on every device, replace your ISP router with OpenWrt, or bottleneck your Gigabit line through a slow VPN or Pi gateway.
> **Pi-NetSafe** turns any Raspberry Pi (even a **\$5, 5-watt 2015 MagPi #40 Pi Zero Rev 1.3** with `475 MB` RAM!) into a zero-bottleneck sidecar: your stock ISP router stays untouched, **99% of normal traffic stays 1-hop direct at full Gigabit speed**, and **only DPI-blocked domains are dynamically detected and handed over** via a `13.9 KB` zero-copy C `splice(2)` proxy (`88.3 Mbps` / `176.6 Mbps` wire hairpin) to Zapret (`nfqws`) — all managed by **Sentinel v3.0** (`<20 MB` RAM AI chatbot, 16-tool MCP Server, WireGuard SVG QR manager, live DNS stream, MQTT home automation engine, WoL manager & Cloudflare IPv6 DDNS).

---

## 🏗️ System Architecture

```mermaid
flowchart TB
    subgraph LAN["🏠 Home LAN (Gigabit Ethernet & Wi-Fi)"]
        PC["💻 PCs (Gigabit / Local Zapret)<br/>Exempt from Auto-DPI"]
        PHONES["📱 Phones, Smart TVs & Consoles<br/>Zero client config needed"]
    end

    subgraph ROUTER["🌐 Stock ISP Fiber Router (Untouched)"]
        GW["1-Hop Direct Gateway<br/>IPv4 + Native Public IPv6"]
        FW["IPv6 IP Filter<br/>Blocks ISP Hijacking DNS"]
    end

    subgraph PI["🍓 Raspberry Pi Zero Sidecar (5W / 475 MB RAM)"]
        PIHOLE["Pi-hole v6 + Unbound DNSSEC<br/>Zero-Wait IPv6 Cache (1.2 ms / 913 QPS)"]
        AUTODPI["Dynamic Auto-DPI (:5336)<br/>Raw TLS vs Zapret Probe"]
        SPLICE["sni_splice (:80/:443)<br/>13.9 KB Zero-Copy C splice(2) Proxy"]
        ZAPRET["Zapret nfqws<br/>DPI Desync Engine"]
        SENTINEL["Sentinel v3.0 (:8080)<br/>Gemini AI • 16 MCP Tools • WireGuard QR • MQTT"]
        REMOTE["Kernel WireGuard (wg0) + Tailscale<br/>+ Cloudflare Tunnel"]
    end

    PC -- "Normal + Exempt Traffic (1 Gbps)" --> GW
    PHONES -- "Normal Traffic (Full Speed)" --> GW
    PHONES -- "DNS (:53 -> :5336)" --> AUTODPI
    AUTODPI -- "1. Ad-block check" --> PIHOLE
    AUTODPI -- "2. Confirmed DPI-blocked ONLY" --> SPLICE
    SPLICE -- "Zero-copy kernel pipe (CT --notrack LAN)" --> ZAPRET
    ZAPRET --> GW
    PIHOLE -- "DNSSEC Root Lookup (IPv6 + IPv4)" --> GW
    REMOTE -. "Encrypted Remote Access" .-> SENTINEL
```

---

## ⚡ How Dynamic Auto-DPI Handover Works

Unlike static blocklists that go stale or VPNs that slow down your whole house, **Dynamic Auto-DPI** automatically discovers ISP DPI blocks in real time while ensuring Pi-hole ad-blocking always wins:

```mermaid
sequenceDiagram
    participant Dev as 📱 Phone / Smart TV
    participant AD as 🧠 Auto-DPI Shim (:5336)
    participant PH as 🛡️ Pi-hole v6 + Unbound
    participant ZP as ⚡ Zapret nfqws

    Dev->>AD: DNS Query (e.g., blocked-site.com)
    AD->>PH: Forward query to Pi-hole (:53)
    alt Ad / Tracker Domain
        PH-->>AD: 0.0.0.0 (Blocked)
        AD-->>Dev: 0.0.0.0 (Pi-hole always wins)
    else Legitimate Domain
        PH-->>AD: Real IP (e.g., 104.18.x.x)
        AD-->>Dev: Real IP (1-hop direct, zero delay)
        Note over AD,ZP: Background Probe: Raw TLS (SO_MARK) vs Zapret TLS
        alt Raw TLS Fails 2x & Zapret Succeeds
            AD->>AD: Persist domain to blocked_domains.json
            Note over Dev,ZP: Subsequent requests return Pi IP -> Transparent SNI Proxy -> Zapret
        end
    end
```

---

## 📊 Real-World Benchmarks & Comparison

Measured on a **Raspberry Pi Zero Rev 1.3 (`1100 MHz` ARMv6, `475 MB` RAM)** behind **Turkcell Superonline Fiber (IPv4 CGNAT + Native IPv6)**:

### Visual Latency Improvement (Lower is Better, ms)

```mermaid
xychart-beta
    title "Real-World Latency: Before (IPv4 CGNAT / Cold DNS) vs After (Native IPv6 + Zero-Wait)"
    x-axis ["Google Ping", "Cloudflare Ping", "DNS (Returning)", "Google TTFB", "Cloudflare TTFB"]
    y-axis "Latency (ms)" 0 --> 550
    bar [44, 46, 210, 428, 527]
    bar [18, 42, 2, 308, 372]
```

### Latency & DNS Speed Breakdown
| Metric | Before (IPv4 CGNAT / Default) | After (Native IPv6 + Zero-Wait) | Improvement |
| :--- | :---: | :---: | :---: |
| **LAN RTT (`PC -> Router / Pi`)** | `1.0 ms` | **`1.0 ms`** *(0 jitter)* | Optimal |
| **Google WAN RTT** | `43.8 ms` *(spiked to 117 ms)* | **`18.0 ms`** *(0 jitter)* | **-25.8 ms (2.4× faster)** |
| **Cloudflare WAN RTT** | `46.0 ms` | **`42.0 ms`** *(0 jitter)* | **-4.0 ms** |
| **HTTPS TTFB (`google.com`)** | `428 ms` *(IPv4 TLS 213 ms)* | **`308 ms`** *(IPv6 TLS 98 ms; IPv4 TLS **127 ms** w/ `hostlist-auto`)* | **-86 ms TLS / -120 ms TTFB** |
| **HTTPS TTFB (`cloudflare.com`)** | `527 ms` *(IPv4 TLS 353 ms)* | **`372 ms`** *(IPv6 TLS 198 ms; IPv4 TLS **310 ms** w/ `hostlist-auto`)* | **-43 ms TLS / -155 ms TTFB** |
| **Pi-hole Cached DNS** | `10 ms` | **`0–5 ms`** *(sub-ms on Pi, `5.4 ms` over LAN IPv6)* | **Instant** |
| **Unbound Returning Domains** | `210 ms` *(cold)* | **`~1–10 ms`** *(`serve-expired`)* | **~20× faster** |

### Why This Beats Other Setups
| Feature | Stock ISP Router | Commercial VPN | Full-Traffic Pi Gateway | **Pi-Zero Sentinel (This Project)** |
| :--- | :---: | :---: | :---: | :---: |
| **Normal Internet Speed** | Full (1 Gbps) | 50–300 Mbps | Bottlenecked by Pi | **Full 1 Gbps (1-hop direct)** |
| **DPI Bypass (All Devices)** | ❌ Blocked | ✅ Yes | ✅ Yes | **✅ Auto-detected, zero client apps** |
| **Ad & Tracker Blocking** | ❌ None | ⚠️ Basic | ✅ Pi-hole | **✅ Pi-hole v6 (1M+ domains) + DNSSEC** |
| **Cached DNS Latency** | `25–50 ms` (ISP) | `40–80 ms` | `2–10 ms` | **`0–2 ms` (Zero-Wait IPv6)** |
| **Gaming / WAN Ping** | CGNAT jitter | +20–60 ms VPN | Extra hop | **`18 ms` Native IPv6 (0 jitter)** |
| **Hardware Cost** | Free | $5–10/mo | $10–50 | **~$5 one-time (2015 Pi Zero)** |
| **Replaces ISP Router?** | — | No | Often | **No — stock router untouched** |

### Gigabit (`1000Mb/s` RTL8153) Throughput & VPN Exit Node on a 2015 Single-Core Pi Zero

> Full 30+ experiment methodology, winning parameters, and reverted dead ends are documented in **[`docs/NETWORK_TUNING.md`](docs/NETWORK_TUNING.md)**.

| Transport / Workload | Throughput | Latency / Notes |
| :--- | :---: | :--- |
| **Raw Unencrypted TCP (`PC → Pi` Upload)** | **`271.5–274.2 Mbps`** | ~92% of real-world USB 2.0 ceiling (`CT --notrack`, `min_free_kbytes=16384`, `rx=1024`, `rx-usecs=60000`) |
| **Raw Unencrypted TCP (`Pi → PC` Download)** | **`185.1–189.3 Mbps`** | `1.0 ms` LAN RTT, `0.0 ms` jitter (`cubic`, `netdev_budget=32`, `tcp_autocorking=0`) |
| **Simultaneous Bidirectional TCP (USB 2.0)** | **`288.7 Mbps`** aggregate | ~95% of physical half-duplex USB 2.0 ceiling (`+38.4 Mbps` via `CT --notrack` + DMA tuning) |
| **Auto-DPI (`13.9 KB` C `splice(2)` `256 KB` pipe)** | **`88.3 Mbps`** *(single)* / **`68.6 Mbps`** *(4× parallel)* | **`176.6 Mbps` wire hairpin**, **`1.8 MB` RAM**, `258 ms` Discord TTFB |
| **Pi-hole + Unbound DNS (Over LAN)** | **`913.2 QPS`** *(10-thread burst)* | **`1.00–1.19 ms`** cached/ad-blocked, `56 ms` cold DNSSEC |
| **Kernel WireGuard (`wg0` / `wireguard.ko`)** | **`11.8 Mbps`** down / **`6.9 Mbps`** up | **`5 ms`** idle / **`11 ms`** loaded ping (`ChaCha20-Poly1305`, 3.1× faster than AES-GCM on ARMv6) |
| **Tailscale (`wireguard-go` userspace)** | `4.4 Mbps` down / `5.1 Mbps` up | `9 ms` idle / `71 ms` loaded ping |
| **Thermals & Power Under Full Load** | **`39.0 °C` → `42.2 °C`** (`+3.2 °C`) | `throttled=0x0` at `1100 MHz` (`1.4000 V`), `125/475 MB` RAM (`0 MB` swap) |

### Resource Footprint on Pi Zero (`475 MB` RAM + `255 MB` ZRAM)
| Service | RAM (RSS) | Purpose |
| :--- | :---: | :--- |
| **Sentinel v3.0 (`pi-agent`)** | `~19.8 MB` | Web UI, Gemini AI, 16 MCP Tools, WireGuard QR, Live DNS, WoL, DDNS, MQTT |
| **Pi-hole v6 + Unbound** | `~65 MB` | Ad-blocking (1M+ domains), DHCP, Recursive DNSSEC |
| **Auto-DPI + `sni_splice` + Zapret** | `~14 MB` | Dynamic DPI detection (`auto_dpi.py`) + `1.8 MB` C `splice(2)` proxy + `nfqws` |
| **Tailscale + Cloudflared + WireGuard** | `~55 MB` | Kernel VPN (`wg0`), Subnet Router, Exit Node, Zero Trust HTTPS Tunnel |
| **Total Used** | **`~125–155 MB`** | **~26–32% of 475 MB RAM** (`0 MB` swap, `39–42 °C`) |

---

## 🌍 Take Your Home Network Anywhere (Tailscale + Native IPv6)

**Pi-NetSafe** doesn't stop at your front door. Connect your phone, laptop, or tablet to **Tailscale**, and every device automatically inherits your home network stack anywhere in the country (4G/5G, hotel, or café Wi-Fi):

- **Sub-10 ms Ad-Free, DPI-Free Browsing Anywhere:** With Tailscale **Global DNS Override** pointed at your Pi, every mobile/remote device gets Pi-hole ad-blocking (1M+ domains) + Unbound Zero-Wait DNSSEC + **Dynamic Auto-DPI** automatically — normal traffic stays fast on your local cellular/Wi-Fi link while DPI-blocked domains seamlessly hand over to your Pi.
- **Home Fiber Exit Node on Untrusted Wi-Fi:** Toggle the Pi's **Tailscale Exit Node** with one tap on public Wi-Fi to encrypt 100% of your traffic and exit through your home fiber IP.
- **Direct P2P Behind IPv4 CGNAT (Native IPv6 Leverage):** Even when your ISP puts IPv4 behind CGNAT, opening `UDP 41641` to your Pi's native public IPv6 address lets Tailscale establish **direct, low-latency peer-to-peer WireGuard tunnels** instead of falling back to slow DERP relays.
- **LAN Subnet Access:** Reach your home NAS, printer, router, or Wake-on-LAN PCs (`192.168.1.0/24`) remotely as if you were sitting on your couch.

---

## 🖥️ Sentinel v3.0 Dashboard Features (`19.8 MB` RAM)

Sentinel (`pi-configs/agent_server.py`) is a **single-file, zero-dependency Python 3** control plane (**`19.8 MB` RSS** measured on a Pi Zero!) with **6 tabs** and **16 live AI/MCP tools**:

- **🤖 Interactive AI Chatbot (16 Tools + Quick Model Switcher):** Supports **Google Gemini** (`gemini-2.5-flash` / `2.5-pro`), OpenAI, or local Ollama — plus a zero-key Edge Tool Router, Clear Chat, and rich Markdown code-block rendering.
- **🩺 11-Service Health Matrix + 60s Watchdog + Live Logs:** Click any service (`pihole-FTL`, `unbound`, `auto-dpi`, `sni-splice`, `zapret-gateway`, `pihole-dns-fw`, `tailscaled`, `cloudflared`, `mosquitto`, `pi-agent`, `wg-quick@wg0`) for live `journalctl` logs or 1-click restart, with automatic **Telegram alerts** on crash/recovery.
- **📡 Live DNS Query Stream (`DNS Live` tab):** Real-time searchable Pi-hole query tail (filterable by domain or blocked-only) with 1-click **Block**, **Allow**, and **+Auto-DPI** buttons per row.
- **🔐 Kernel WireGuard (`wg0`) Peer & SVG QR Manager:** View live connected peers (`↓/↑ MB`), add new peers with automatic IP allocation (`10.66.66.x` / `fd42:42:42::x`), and scan an **inline SVG QR code** straight from the browser (`qrencode`).
- **🔌 LAN Devices, DHCP Pin/Rename & Universal WoL:** Pin or rename `.local` static DHCP leases right in the UI, toggle per-device **Auto-DPI / Exempt** firewall rules, and wake any LAN PC with 1 click.
- **🛡️ Intrusion Alerts, 1-Click Backup & Benchmark:** Alerts on **new unknown MAC addresses** joining your Wi-Fi/LAN, downloads a live **`.tar.gz` config & SQLite backup** (`GET /api/backup` or 1-click USB drive save), runs 1-click latency benchmarks, and sends an optional **Daily Health Digest** via Telegram.
- **🧩 Auto-Detected USB Hub Peripherals:** Automatically displays cards for mounted USB backup drives, **RTL-SDR** dongles (`dump1090` / `rtl_433`), and **IoT / Camera MQTT** feeds whenever connected.
- **📈 24h SVG Sparklines & Cloudflare IPv6 DDNS:** Zero-dependency rolling 24h SQLite graphs (CPU Temp, RAM %, IPv4/IPv6 ping) and automatic Cloudflare `AAAA` prefix sync.

---

## 🔌 Built-in MCP Server (Model Context Protocol)

Sentinel exposes a native **JSON-RPC 2.0 MCP Server** at `http://<PI_IP>:8080/mcp` (and tool discovery at `GET /mcp/tools`) so external AI agents (Antigravity, Claude Desktop, Cursor, Hermes) can directly inspect and control your home network:

- **16 Exposed MCP Tools:** `get_system_telemetry`, `health_audit`, `lan_devices`, `dhcp_pin`, `wake_on_lan`, `auto_dpi`, `dns_recent_queries`, `pihole_analytics`, `pihole_control`, `wg_peers`, `run_benchmark`, `mqtt_publish`, `automation_rules`, `remote_access_status`, `network_diagnostics`, and `service_logs`.
- **Quick Test:**
  ```bash
  curl -s -X POST http://<PI_IP>:8080/mcp \
    -H "Content-Type: application/json" \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"health_audit","arguments":{}}}'
  ```

---

## 🏡 Lightweight MQTT Home Automation & Telegram Bot

Instead of running heavy Node-RED (`150+ MB` RAM), Sentinel includes a **pure-Python MQTT 3.1.1 event engine** + SQLite rule builder right in the **MQTT & Rules** tab:

- **Event-Driven Rules (`IF topic/payload MATCHES -> DO action`):**
  - `wol`: Trigger Wake-on-LAN Magic Packets (e.g., `home/pc/wake = 1` wakes your workstation from Home Assistant, phone shortcut, or smart button).
  - `mqtt_pub`: Publish chained MQTT responses (e.g., `home/ping -> home/pong` heartbeats).
  - `shell`: Execute custom local commands on the Pi.
- **Built-in Telegram Bot Poller:** Enter a Telegram Bot Token & Allowed Chat ID in **Settings** to chat with your Sentinel AI agent and control Pi-hole/WoL/Auto-DPI directly from Telegram.

---

## ⚙️ Full Configuration (Zero Hardcoded Assumptions)

Every network parameter is auto-detected during install and stored cleanly in **`/etc/pi-netsafe.conf`** (or editable live in Sentinel's **Settings** modal):

| Setting | Location | Description |
| :--- | :--- | :--- |
| `LAN_IFACE`, `LAN_IP`, `LAN_SUBNET`, `LAN_BROADCAST` | `/etc/pi-netsafe.conf` | Auto-detected interface & subnet (works on `192.168.0.x`, `192.168.1.x`, `10.0.0.x`, `eth0`/`wlan0`) |
| `ZAPRET_OPTS` | `/etc/pi-netsafe.conf` | Customize `nfqws` desync flags for any ISP |
| `EXEMPT_IPS` / `/etc/pi-netsafe-exempt.list` | `/etc/pi-netsafe.conf` + UI | Devices that bypass Auto-DPI (also toggleable 1-click in the UI) |
| `SENTINEL_PORT`, `PIHOLE_HTTP_PORT`, `MQTT_PORT` | `/etc/pi-netsafe.conf` | Custom service ports (`8080`, `8088`, `1883`) |
| `upstream_sni_proxy`, `local_hosts` | `/opt/auto-dpi/config.json` | Optional VPS SNI proxy for 100+ Mbps geo-unblocking |
| Gemini / OpenAI / Ollama, WoL MAC, Cloudflare DDNS, Telegram | Sentinel UI -> Settings | Masked secret storage in local SQLite |

---

## 🧰 Tech Stack

| Layer | Technologies Used |
| :--- | :--- |
| **DNS & Privacy** | **Pi-hole v6** (1M+ blocklists + DHCPv4), **Unbound** (Recursive DNSSEC + Zero-Wait IPv6 `serve-expired`) |
| **Anti-DPI Engine** | **Zapret (`nfqws`)**, **Dynamic Auto-DPI** (async Python DNS shim + `13.9 KB` C `splice(2)` SNI proxy + `SO_MARK` TLS probe + `CT --notrack`) |
| **VPN & Remote Access** | **Kernel WireGuard (`wg0`)** (`wireguard-tools` + inline SVG `qrencode`), **Tailscale** (Subnet Router + Exit Node + MagicDNS), **Cloudflare Zero Trust Tunnel (`cloudflared`)** |
| **Control Plane & AI** | **Sentinel v3.0** (Zero-dependency Python 3 + SQLite + Inline SVG), **Google Gemini / OpenAI / Ollama** (Function Calling), **MCP (JSON-RPC 2.0, 16 tools)** |
| **Automation & OS** | **Mosquitto MQTT 3.1.1**, **Wake-on-LAN (Magic Packet)**, **Cloudflare IPv6 DDNS**, **DietPi / Debian Bookworm + ZRAM** |

---

## 🌐 Router Configuration Guide (ZTE H3600 V9 & Any ISP Fiber Router)

Because Pi-Zero Sentinel works as a **sidecar**, you only need 4 quick settings on your stock ISP router:

1. **Pin Your Pi's IP:** Reserve a static IP for your Pi (e.g., `192.168.1.9`) — or disable the router's **DHCPv4 Server** and enable **Pi-hole DHCPv4** (recommended, prevents ISP Secondary DNS leaks).
2. **IPv6 DHCPv6 DNS:** In **LAN -> IPv6 -> DHCPv6 Server**, set **DNS Delegate Type = Manual** and enter your Pi's link-local IPv6 address (find it via `ip -6 addr show eth0 | grep fe80`, e.g., `fe80::xxxx:xxxx:xxxx:xxxx`). Leave **RA Service = On** so your router continues handling native IPv6 prefix delegation at full speed.
3. **Block ISP IPv6 DNS Hijacking (Optional but Recommended):** In **Security -> Firewall -> IP Filter (IPv6)**, add a `Drop` rule from `LAN -> WAN_INTERNET` targeting your ISP's IPv6 DNS prefix (e.g., `2a02:e0:4f10::/48` on Turkcell Superonline) so devices cannot leak past Pi-hole.
4. **Direct IPv6 Tailscale / WireGuard (Optional):** Add an `Accept` rule from `WAN_INTERNET -> LAN` for `UDP 41641` (Tailscale) or `UDP 51820` (WireGuard) to your Pi's global IPv6 address for direct peer-to-peer connections behind IPv4 CGNAT.

---

## 🚀 Quick Start (Automated Installer)

Works on **Raspberry Pi Zero (ARMv6), Pi Zero 2 W, Pi 3, Pi 4, and Pi 5** running Debian / DietPi / Raspberry Pi OS:

```bash
git clone https://github.com/erdometo/pi-netsafe.git
cd pi-netsafe
sudo bash scripts/build-deps.sh   # Compiles zapret (nfqws) for your CPU & installs Tailscale/cloudflared
sudo bash scripts/install.sh      # Interactive setup (or --all for full unattended install)
```

The interactive installer lets you choose which modules to install:
1. **Unbound Zero-Wait IPv6 DNSSEC** + WireGuard tools + Pi-hole v6 `Restart=always` hardening
2. **Dynamic Auto-DPI + `sni_splice` + Zapret Gateway** + `AUTODPI_DNS` / `CT --notrack` firewall + `nic-tune` & `sysctl` optimization
3. **Pi-NetSafe Sentinel v3.0** (Dashboard, AI Chatbot, 16 MCP Tools, WireGuard QR, Live DNS, WoL, DDNS, MQTT)
4. **Tailscale** (Subnet Router + Exit Node) & **Cloudflare Tunnel** (`cloudflared`)

> For non-interactive full installation: `sudo bash scripts/install.sh --all`

---

## 🧩 Hardware Recommendations

| Component | Recommended | Avoid |
| :--- | :--- | :--- |
| **SBC** | Raspberry Pi Zero / Zero 2 W / Pi 4 / Pi 5 | — |
| **USB Ethernet** | **Realtek RTL8153** (`USB 2.0/3.0`, **`274–289 Mbps`** tuned on Pi Zero!) | CoreChip `SR9700` / `DM9601` (stuck at `12 Mbps` USB 1.1 & drops IPv6 multicast!) |
| **Power** | Stable `5V / 2A+` supply | Underpowered USB ports |

---

## 📁 Repository Structure

```text
├── README.md                     # Architecture, benchmarks & quick-start guide
├── LICENSE                       # MIT License
├── CONTRIBUTING.md               # Contribution & PR guidelines
├── SECURITY.md                   # Security hardening & disclosure policy
├── scripts/
│   ├── build-deps.sh             # Architecture-aware builder (zapret, sni_splice, Tailscale, cloudflared)
│   └── install.sh                # Modular automated installer (Pi-NetSafe v3.0)
├── .github/workflows/ci.yml      # Automated CI (Python, gcc -Werror, bash/sh -n, JSON, secret scan)
├── pi-configs/
│   ├── pi-netsafe.conf.example   # Central configuration template (/etc/pi-netsafe.conf)
│   ├── agent_server.py           # Sentinel v3.0 (AI, 16 MCP tools, WireGuard QR, Live DNS, MQTT, WoL)
│   ├── auto_dpi.py               # Dynamic Auto-DPI DNS shim (auto DNS-only when sni_splice is active)
│   ├── sni_splice.c              # 13.9 KB zero-copy Linux splice(2) SNI/HTTP proxy (256 KB kernel pipe)
│   ├── sni-splice.service        # Systemd unit for sni_splice
│   ├── auto_dpi_config.json      # Auto-DPI config (auto IP detection + optional VPS proxy)
│   ├── 99-pi-2026.conf           # Empirically tuned sysctl profile (budget=32, cubic, min_free_kbytes=16384)
│   ├── nic-tune.sh               # RTL8153 hardware tuning (rx=1024, rx-usecs=60000, txqueuelen=2000, eee off)
│   ├── nic-tune.service          # Systemd oneshot unit for nic-tune.sh
│   ├── unbound-pi.conf           # Zero-Wait IPv6 Recursive DNSSEC config
│   ├── pihole-dns-fw.sh          # IPv4/IPv6 DNS firewall + AUTODPI_DNS split + LAN CT --notrack bypass
│   ├── zapret_gateway.sh         # Configurable Zapret nfqws DPI desync wrapper (--hostlist-auto)
│   ├── 50-rtl8153-power.rules    # Disable USB autosuspend on RTL8153 & Genesys hub
│   ├── cpu-performance.service   # Lock CPU governor to performance
│   └── *.service                 # Hardened systemd unit files
└── docs/
    ├── NETWORK_TUNING.md         # 30+ empirical A/B benchmarks (what worked & what didn't on ARMv6)
    ├── ARCHITECTURE_AND_HISTORY.md
    ├── OPERATIONS_RUNBOOK.md
    └── PHASE_4_5_ROADMAP.md
```

---

## 📜 License

Released under the [MIT License](LICENSE). Contributions, PRs, and ISP-specific Zapret profiles are welcome!
