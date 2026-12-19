# ⚡ Empirical Network Tuning Guide (Pi Zero ARMv6 + RTL8153 USB 2.0)

How we pushed a **\$5 2015 single-core Raspberry Pi Zero Rev 1.3** (`BCM2835`, `1100 MHz` ARM11, `475 MB` RAM, Linux `6.12`, Realtek `RTL8153` over USB 2.0) from `~75 Mbps` raw / `28 Mbps` proxied all the way to **`274 Mbps` raw LAN, `288.7 Mbps` simultaneous bidirectional (~95% of USB 2.0's physical ceiling), and `88.3 Mbps` (`176.6 Mbps` wire hairpin) live HTTPS DPI-bypass**, while keeping **DNS latency at `1.19 ms`**.

Every setting in [`pi-configs/99-pi-2026.conf`](../pi-configs/99-pi-2026.conf), [`pi-configs/nic-tune.sh`](../pi-configs/nic-tune.sh), and [`pi-configs/pihole-dns-fw.sh`](../pi-configs/pihole-dns-fw.sh) was validated through deterministic A/B hill-climbing benchmarks — **never guesswork**.

---

## 1. Hardware & Physical Ceilings

| Layer | Specification | Practical Ceiling on Pi Zero |
| :--- | :--- | :--- |
| **SoC / CPU** | `BCM2835` single-core ARM1176JZF-S (`1100 MHz`, `core_freq=500`, `sdram_freq=500`) | No AES-NI / NEON; single core handles IRQ + SoftIRQ + TCP + proxy |
| **USB Controller** | Synopsys `dwc_otg` USB 2.0 High-Speed (`480 Mbps` half-duplex, `512 B` max bulk packet) | **`~280–320 Mbps`** real-world payload after USB + TCP/IP framing |
| **USB Driver** | Out-of-tree `dwc_otg` (`fiq_enable=Y`, `fiq_fsm_enable=Y`, `lpm_enable=0`) | Faster than mainline `dwc2` in host mode thanks to ARM FIQ |
| **NIC** | Realtek `RTL8153` (`r8152` mainline Linux 6.12, `1000Mb/s` Full Duplex) | Mainline 6.12 driver matches vendor DKMS on USB 2.0 with lower CPU overhead |
| **Crypto Ceiling** | OpenSSL `ChaCha20-Poly1305`: `40.3 MB/s` vs `AES-128-GCM`: `13.0 MB/s` | Kernel WireGuard hits `11.8 Mbps` down / `6.9 Mbps` up (`5 ms` ping) |

> **Why `sni_splice` beats `curl https://` by 2.8×:** Downloading HTTPS directly on the Pi Zero tops out at `31.5 Mbps` due to software TLS decryption on ARMv6. [`sni_splice.c`](../pi-configs/sni_splice.c) peeks only the first TLS ClientHello packet for the SNI hostname, then splices encrypted ciphertext directly between sockets in kernel space (`splice(2)` with a `256 KB` pipe), hitting **`88.3 Mbps` (`176.6 Mbps` simultaneous wire hairpin)** using only **`1.8 MB` RAM**.

---

## 2. Winning Optimizations (Verified & Persisted)

All 8 optimizations below produced measurable, reproducible gains with zero stability or latency regressions:

| # | Optimization | Where Configured | Measured Impact | Why It Works on Single-Core ARMv6 |
| :---: | :--- | :--- | :--- | :--- |
| **1** | **Gigabit Cat 6 + `autoneg on`** | `nic-tune.sh` | `sni_splice`: `31.7 → 69.1 Mbps` (**2.2×**) | Eliminates 100M wire contention during bidirectional hairpinning |
| **2** | **`net.core.netdev_budget = 32`** *(was `300`)* | `99-pi-2026.conf` | `+23.5 Mbps` combined (`+22.7%` on `sni_splice`) | Short SoftIRQ slices prevent RX polling from starving userspace/TCP threads on 1 core |
| **3** | **`ethtool -G eth0 rx 1024`** *(was `100`)* | `nic-tune.sh` | `+12.6 Mbps` (`213 → 221 Mbps` UP) | Buffers USB RX bursts without overflowing the Pi Zero's 128 KB L2 cache |
| **4** | **`ethtool -C eth0 rx-usecs 60000`** *(was `15000`)* | `nic-tune.sh` | **`+45.3 Mbps`** (`214 → 257.6 Mbps` UP), DNS `1.26 ms` | Coalesces bulk USB frames into fewer interrupts while still flushing small DNS packets immediately |
| **5** | **`ip link set eth0 txqueuelen 2000`** | `nic-tune.sh` | `+4.4 Mbps` | Absorbs Gigabit TX bursts without tail drops |
| **6** | **`tcp_congestion_control = cubic` + `tcp_autocorking = 0`** | `99-pi-2026.conf` | `+17.1 Mbps` (`Pi → PC`: `169 → 184.4 Mbps`) | Avoids BBR software pacing CPU overhead and TX corking stalls on a 1-core ARM11 |
| **7** | **`iptables -t raw CT --notrack`** *(LAN↔Pi TCP `! --dport 53`)* | `pihole-dns-fw.sh` | **Simultaneous `250.3 → 287.1 Mbps` (+36.8)**, DNS `1.19 ms` | Bypasses `nf_conntrack` + `CONNMARK` hash lookups on the LAN leg of `sni_splice` while keeping Zapret's outbound `connbytes` rule 100% intact |
| **8** | **`vm.min_free_kbytes = 16384`** *(was `2788 KB`)* | `99-pi-2026.conf` | `UP 253.7 → 271.5`, `DOWN 174.3 → 185.1`, `SIMUL 288.7 Mbps` | Guarantees free atomic RAM pages so USB DMA interrupt handlers never stall on page reclaim |

---

## 3. What Did *Not* Work (Tested & Reverted)

Documented here so nobody wastes time re-testing dead ends on a single-core Pi Zero:

| Setting Tested | Result vs. Baseline | Why It Regressed |
| :--- | :---: | :--- |
| **`netdev_budget = 600` + `backlog = 2000`** | `sni_splice`: `64.5 → 49.5 Mbps` (`-23%`) | SoftIRQ monopolizes the single core and starves `sni_splice` threads |
| **`ethtool -G eth0 rx 4096`** | `397.5 → 341.3 Mbps` (`-56 Mbps`) | Giant ring buffer thrashes the ARM11's 16 KB L1 / 128 KB L2 cache |
| **`ethtool -K eth0 tso off`** | `SIMUL: 300.9 → 146.9 Mbps` (`-211` score) | Proves `RTL8153` hardware TSO saves massive ARM11 CPU cycles |
| **`ethtool -K eth0 rx-gro-list on`** | `451.5 → 388.0 Mbps` (`-63.5 Mbps`) | Extra GRO list management overhead on single-core USB RX |
| **`tcp_sack = 0` + `tcp_dsack = 0`** | LAN `SIMUL: 300.9 Mbps`, **WAN crashed to `8.7 Mbps`** | Lossless LAN loved it, but real-world WAN packet loss collapsed throughput (`26.7` vs `35.9 Mbps` with `sack=1`) — **keep `tcp_sack = 1`!** |
| **Threaded NAPI (`eth0/threaded = 1`)** | `DOWN: 217.3 Mbps`, **`SIMUL: -38` & DNS `15.25 ms`** | Moving NAPI to a normal-priority thread starved simultaneous RX/TX and spiked DNS 12× |
| **NAPI `defer=2..10` + `gro_flush=20..100us`** | `-30` to `-38` combined score | Adds polling spin/timer overhead on top of `r8152`'s already-optimal hardware RX aggregation |
| **`busy_poll = 50` + `busy_read = 50`** | `SIMUL: 288.7 → 236.9 Mbps` (`-71` score) | Spinning sockets directly compete with SoftIRQ on a 1-core CPU |
| **`tcp_timestamps = 0`** | `DOWN: 185.1 → 138.5 Mbps` (`-73` score) | Hurts RTT estimation and CUBIC pacing precision |
| **`rx-usecs = 100000 / 200000`** | `-2.8` to `-24.2 Mbps` | Beyond `60000 us`, coalescing waits start delaying ACKs |

---

## 4. End-to-End Progression Summary

| Milestone | `PC → Pi` Upload | `Pi → PC` Download | Simultaneous Bi-Dir | `sni_splice` Internet | DNS Avg |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Legacy `SR9700` USB 1.1 (`12M`)** | `~9 Mbps` | `~9 Mbps` | `~8 Mbps` | `~4 Mbps` | `10 ms` |
| **`RTL8153` on forced `100Mb/s` link** | `~75 Mbps` | `~75 Mbps` | — | `28.1–31.7 Mbps` | `~5 ms` |
| **`RTL8153` on `1000Mb/s` Cat 6 (untuned)** | `182.7 Mbps` | `98.8 Mbps` | — | `69.1 Mbps` | `1.56 ms` |
| **Round 1–2 Hill-Climb (`budget/rx/cubic`)** | `262.2 Mbps` | `189.3 Mbps` | `252.3 Mbps` | **`88.3 Mbps`** | `1.26 ms` |
| **Deep Netfilter + VM (`CT --notrack` + `min_free_kbytes`)** | **`271.5–274.2 Mbps`** | **`185.1–189.3 Mbps`** | **`288.7 Mbps`** | **`88.3 Mbps`** *(176.6 hairpin)* | **`1.19 ms`** |
