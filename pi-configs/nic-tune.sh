#!/bin/sh
# Pi-NetSafe NIC Hardware Tuning (Empirically optimized for RTL8153 USB Gigabit on ARMv6/ARMv8)
# Safe on any interface: unsupported ethtool flags are skipped gracefully.
[ -f /etc/pi-netsafe.conf ] && . /etc/pi-netsafe.conf

if [ -z "$LAN_IFACE" ] || [ "$LAN_IFACE" = "auto" ]; then
  LAN_IFACE="$(ip -4 route show default | awk '{print $5; exit}')"
  [ -z "$LAN_IFACE" ] && LAN_IFACE="eth0"
fi

[ -d "/sys/class/net/${LAN_IFACE}" ] || exit 0

# Ensure Gigabit autonegotiation is enabled and Energy-Efficient Ethernet (EEE) is disabled
ethtool -s "$LAN_IFACE" autoneg on 2>/dev/null || true
ethtool --set-eee "$LAN_IFACE" eee off 2>/dev/null || true

# Enable UDP GRO forwarding (helps WireGuard/Tailscale), keep rx-gro-list off (avoids ARMv6 regression)
ethtool -K "$LAN_IFACE" rx-udp-gro-forwarding on rx-gro-list off 2>/dev/null || true

# RTL8153 sweet spots (validated in docs/NETWORK_TUNING.md):
# - RX ring 1024 (beats 100/256/512; 4096 thrashes Pi Zero L2 cache)
# - RX coalescing 60000 us (+45 Mbps bulk throughput with 1.2 ms DNS intact)
# - TX queue length 2000 (absorbs Gigabit bursts without tail drops)
ethtool -G "$LAN_IFACE" rx 1024 2>/dev/null || true
ethtool -C "$LAN_IFACE" rx-usecs 60000 2>/dev/null || true
ip link set "$LAN_IFACE" txqueuelen 2000 2>/dev/null || true
