# Architecture & Complete Session History

This document preserves every architectural design, benchmark result, hardware fix, and bug investigation completed across the setup of the **Raspberry Pi Zero Rev 1.3 (`192.168.1.9`)** home infrastructure.

---

## 1. End-to-End Architecture Diagram

```mermaid
flowchart TD
    subgraph Internet["Internet & Cloud"]
        ISP["Turkcell Superonline Fiber (CGNAT)"]
        CF["Cloudflare Zero Trust Edge (Frankfurt QUIC x4)\nsentinel.example.com (Email OTP)"]
        TS["Tailscale Mesh / STUN\ntailnet-xxxx.ts.net"]
    end

    subgraph HomeLAN["Home LAN (192.168.1.0/24)"]
        ZTE["ZTE H3600 V9 Router\n192.168.1.1 (DHCP Off)"]
        PC["MY-PC (192.168.1.6 / 100.64.0.20)\nLocal Windows Zapret • Full Fiber Speed"]
        PH["Phones / TVs (MyPhone 192.168.1.13)\nZero Client Apps Needed"]

        subgraph PiZero["Raspberry Pi Zero Rev 1.3 (192.168.1.9 / 100.64.0.10)"]
            FW["iptables AUTODPI_DNS + PIHOLE_DNS"]
            ADPI["auto-dpi.service\nUDP :5336 DNS Shim + TCP :80/:443 SNI Proxy"]
            FTL["pihole-FTL (:53 DNS, :67 DHCP, :8088/:8443 Web)\n2.24M Blocked Domains"]
            UNB["Unbound (:5335 DNSSEC)"]
            ZAP["Zapret nfqws (Queue 200)\nmultidisorder TLS SNI Desync"]
            SEN["Sentinel AI & MQTT (:8080)\nMosquitto + Wake-on-LAN"]
            CFD["cloudflared (GOARM=6)"]
            TSD["tailscaled (GOARM=6)"]
        end
    end

    PC -- "DNS :53 (Exempted in AUTODPI_DNS)" --> FTL
    PH -- "DNS :53 -> Redirected to :5336" --> ADPI
    ADPI -- "1. Check Ad/Malware Block" --> FTL
    FTL --> UNB
    ADPI -- "2. Blocked SNI Host -> Returns 192.168.1.9" --> PH
    PH -- "HTTPS :443 (Blocked Sites Only)" --> ADPI
    ADPI -- "Outbound via Unbound :5335" --> ZAP
    ZAP --> ZTE
    PC -- "All Traffic (1000 Mbps Direct)" --> ZTE
    PH -- "Normal Sites (1000 Mbps Direct)" --> ZTE
    ZTE --> ISP
    CFD -. "Outbound QUIC :7844" .-> CF
    TSD -. "Direct UDP Hole-Punch (:41641)" .-> TS
```

---

## 2. Hardware, Kernel & OS Stabilization (Tiers 1–3)

### Fixing the 500 MHz SDRAM Lockup & Watchdog
- **Symptom:** Un-volted `500 MHz` SDRAM overclock caused silent freezes after ~12m40s uptime.
- **Fix:** Set `over_voltage_sdram=1` (`1.2250V`) alongside `1100 MHz` `performance` governor + enabled Broadcom hardware watchdog (`dtparam=watchdog=on` + `/etc/systemd/system.conf.d/99-watchdog.conf` `RuntimeWatchdogSec=10s` on `/dev/watchdog0`).
- **Verification:** `memtester 64M 1` passed (`exit 0`), OTP warranty bit intact (`30:00900093`), `throttled=0x0`, multi-day continuous uptime (`7+ days`) confirmed with zero lockups.

### Power, RAM & SD Card Wear Reduction
- Disabled composite video (`enable_tvout=0`, `vec` clock `108 MHz -> 0 Hz`, `display_power=0`).
- Added `usbcore.autosuspend=-1` in `/boot/firmware/cmdline.txt` to prevent USB NIC drops.
- Removed disk `/var/swap` in favor of **`/dev/zram0` (`255 MB`)**.
- Purged legacy `lighttpd`, `php-common`, and 14 `php8.2-*` packages (Pi-hole v6 uses embedded C webserver in `pihole-FTL`); protected `psmisc` (`killall`).
- Tuned Pi-hole v6 SD writes: `dns.queryLogging = false`, `database.DBinterval = 300`, `database.maxDBdays = 2`.

### USB NIC Bottleneck Discovery & `tcp_rmem` Benchmark
- **Hardware Root Cause:** `lsusb` + `/sys/bus/usb/devices/1-1/speed` revealed the Ethernet adapter (`0fe6:9700 CoreChip SR9700 / DM9601`) runs at **`12 Mbps` (`USB 1.1` Full-Speed)** with a ~`16 KB` SRAM FIFO, even though the Pi Zero's controller (`usb1`) is **`480 Mbps` USB 2.0 High-Speed**.
- **A/B Benchmark (`16 KB` vs `64 KB` `tcp_rmem`):**
  - `64 KB` gave `5.25 Mbps` RX but caused `2/3` DNS/ping timeouts under flood due to SR9700 buffer overflow.
  - **`tcp_rmem = 4096 12288 16384` (`16 KB`)** + `fq_codel` + `bbr` (`qlen 40`): **`5.13 Mbps` TX / `4.45 Mbps` RX** with **`20/20` (`2.73–7.46 ms`) zero-loss DNS responses** under heavy transfer flood.
- **Pi-hole v6 DNS Benchmarks:** Warm LAN `p50 = 2.88 ms`, Ad-sinkhole `p50 = 1.86 ms`, `100q/10t = 710.2 QPS` (`0` timeouts), `400q/50t = 488.3 QPS` (`0` timeouts).

---

## 3. Pi-hole v6 Blocklists, DHCP & Outage Fix

### State-of-the-Art Blocklist Upgrade (`2,243,180` Unique Domains)
Replaced 6 overlapping legacy Firebog lists with 4 actively curated lists:
1. **HaGeZi Multi Pro** (`236,199` domains) — ads, trackers, telemetry.
2. **HaGeZi Threat Intelligence Feeds (TIF)** (`2,010,239` domains) — malware, phishing, ransomware, C2.
3. **HaGeZi NSFW** (`81,546` domains) — adult content filter (toggleable in Pi-hole UI -> Lists + Update Gravity).
4. **Turk-AdFilter (`omerdduran/turk-adfilter`)** (`1,421` domains) — Turkish ad/tracker networks.

### Migrating DHCP from `ZTE H3600 V9` to Pi-hole
- **Why:** The ZTE router was advertising `Secondary DNS = 1.1.1.1`, causing Windows and Android clients to query `1.1.1.1` in parallel and bypass both Pi-hole blocking and Auto-DPI.
- **Configuration:** Disabled DHCP on ZTE (`192.168.1.1`), enabled Pi-hole DHCP (`192.168.1.50`–`192.168.1.240`, `Gateway = 192.168.1.1`), and pinned 3 static leases:
  - `00:11:22:33:44:66` -> `192.168.1.6` (`MY-PC`)
  - `00:11:22:33:44:77` -> `192.168.1.9` (`pizero` / `pi.local`)
  - `00:11:22:33:44:88` -> `192.168.1.13` (`MyPhone` — keeps Android Wireless Debugging IP fixed)

### Root Cause & Fix for the `pihole-FTL` Outage
- **Root Cause:** Sending `SIGHUP` (`killall -HUP pihole-FTL`) terminated `pihole-FTL -f` (`code=killed, signal=HUP`), and Pi-hole's stock unit lacked `Restart=always`, leaving `pihole-FTL` `inactive (dead)` (dropping both DNS `:53` and DHCP `:67`).
- **Fix:** Removed `SIGHUP` calls completely and added `/etc/systemd/system/pihole-FTL.service.d/99-always-restart.conf` (`Restart=always`, `RestartSec=2s`, `RestartForceExitStatus=HUP INT TERM`).

---

## 4. Phases 1–3: Remote Access & Sentinel Rework

### Phase 1: Custom `GOARM=6` Cross-Compilation
- Built `tailscaled v1.104.7` (`18.15 MB`) and `cloudflared 2026.11.1` (`25.76 MB`) on Windows (`Go 1.27.4`) with `GOOS=linux GOARCH=arm GOARM=6 CGO_ENABLED=0`.
- Installed `wireguard-tools` (`/usr/bin/wg`, `wg-quick`, kernel `wireguard` module) and `qrencode` for Phase 4.

### Phase 2: Tailscale Mesh & Subnet Router
- Deployed `tailscaled.service` (`GOMEMLIMIT=64MiB`, `~27 MB` RSS) with `--advertise-routes=192.168.1.0/24 --accept-dns=false --hostname=pizero`.
- Solved `/32` `tailscale0` DNS drop by setting Pi-hole `dns.listeningMode = ALL` paired with `/usr/local/sbin/pihole-dns-fw.sh` (`PIHOLE_DNS` / `PIHOLE_DNS6` chains allowing `:53` strictly on `lo`, `eth0 192.168.1.0/24`, `tailscale0 100.64.0.0/10`, and `wg0 10.66.66.0/24`).
- Configured Tailscale Admin Console **Global Nameserver = `100.64.0.10` + Override DNS ON** + MagicDNS (`tailnet-xxxx.ts.net`).
- **Wireless Debugging Latency Catch:** Set `--accept-routes=false` (`Use Tailscale subnets` OFF) on `my-pc` while at home so Windows doesn't prefer Tailscale's `Metric 5` subnet route over `On-link` Wi-Fi (`Metric 301`), keeping `192.168.1.6 <-> 192.168.1.13` 1-hop direct (`3 ms`).

### Phase 3: Cloudflare Tunnel & Sentinel Upgrade
- Deployed `cloudflared.service` (`--no-autoupdate`, `--metrics 127.0.0.1:20241`, `--token-file /etc/cloudflared/token` mode `0600`, `GOMEMLIMIT=64MiB`, `~32.5 MB` RSS) — `4` active QUIC connections in Frankfurt (`fra`).
- Protected `https://sentinel.example.com` (`-> http://127.0.0.1:8080`) behind **Cloudflare Zero Trust Access** (Email OTP).
- Reworked `/opt/pi-agent/agent_server.py`:
  - Restored MQTT automation rules in `/opt/pi-agent/pi_agent.db`:
    1. `Wake Laptop on MQTT Command`: `home/pc/wake` (`1`) -> `wol` `00:11:22:33:44:66`
    2. `Heartbeat Echo Responder`: `home/ping` -> `mqtt_pub` `home/pong` (`PiZero-2026-Alive`)
  - Added `remote_access_status` and `service_logs` AI tools, `GET /api/remote`, `do_HEAD` (`200 OK`), 6-turn chat history memory, and a responsive dark glassmorphic dashboard UI.

---

## 5. Whole-Home Dynamic Auto-DPI Handover (`auto-dpi.service`)

- **Goal:** Keep normal sites 100% uncapped via `192.168.1.1`, dynamically detect Superonline SNI DPI blocks with zero manual domain lists, unblock phones/TVs automatically, and keep `MY-PC` (`192.168.1.6`) completely uncapped using its own local Windows `Zapret`.
- **Implementation (`/opt/auto-dpi/auto_dpi.py`):**
  1. `iptables -t nat PREROUTING` (`AUTODPI_DNS`) exempts `192.168.1.6` & `100.64.0.20` (goes straight to `pihole-FTL :53`) and redirects other LAN/Tailscale `:53` UDP queries to `auto-dpi` (`:5336`).
  2. `auto-dpi` checks `pihole-FTL` (`127.0.0.1:53`) **first** so `0.0.0.0` ad/malware blocks always win.
  3. On newly seen domains, `auto-dpi` compares **2 consecutive raw TLS handshakes** (`SO_MARK = 0x40000000`, bypassing `Zapret`) against a `Zapret`-desynced TLS handshake. If raw fails twice and `Zapret` succeeds, the domain is persisted in `/opt/auto-dpi/blocked_domains.json` and answered with `192.168.1.9` (`AAAA`/`HTTPS` records suppressed to prevent IPv6/QUIC stalls; `www.` and apex paired automatically).
  4. `auto-dpi` owns `0.0.0.0:80` & `:443`: local names (`pi.hole`, `pi.local`, `192.168.1.9`, `100.64.0.10`, `pihole.example.com`) proxy to Pi-hole UI (`127.0.0.1:8088` / `:8443`), while blocked external SNI hosts resolve via Unbound (`:5335`) and egress through `/opt/zapret/nfqws`.
  5. Android phones must have **Private DNS = Off** and **Chrome Secure DNS = Off** so they don't bypass `192.168.1.9`.
