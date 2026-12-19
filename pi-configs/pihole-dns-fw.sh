#!/bin/sh
# Pi-NetSafe DNS Firewall & Per-Client Auto-DPI Split
# Reads /etc/pi-netsafe.conf if present; auto-detects LAN interface & subnet otherwise.
[ -f /etc/pi-netsafe.conf ] && . /etc/pi-netsafe.conf

if [ -z "$LAN_IFACE" ] || [ "$LAN_IFACE" = "auto" ]; then
  LAN_IFACE="$(ip -4 route show default | awk '{print $5; exit}')"
  [ -z "$LAN_IFACE" ] && LAN_IFACE="eth0"
fi
if [ -z "$LAN_SUBNET" ] || [ "$LAN_SUBNET" = "auto" ]; then
  LAN_SUBNET="$(ip -4 -o route show dev "$LAN_IFACE" scope link | awk '{print $1; exit}')"
  [ -z "$LAN_SUBNET" ] && LAN_SUBNET="192.168.1.0/24"
fi
[ -z "$WG_SUBNET" ] && WG_SUBNET="10.66.66.0/24"

# 1. Restrict Pi-hole DNS (:53) strictly to loopback, LAN, Tailscale, and WireGuard
iptables -N PIHOLE_DNS 2>/dev/null || iptables -F PIHOLE_DNS
iptables -C INPUT -p udp --dport 53 -j PIHOLE_DNS 2>/dev/null || iptables -I INPUT 1 -p udp --dport 53 -j PIHOLE_DNS
iptables -C INPUT -p tcp --dport 53 -j PIHOLE_DNS 2>/dev/null || iptables -I INPUT 1 -p tcp --dport 53 -j PIHOLE_DNS
iptables -A PIHOLE_DNS -i lo -j RETURN
iptables -A PIHOLE_DNS -i "$LAN_IFACE" -s "$LAN_SUBNET" -j RETURN
iptables -A PIHOLE_DNS -i tailscale0 -s 100.64.0.0/10 -j RETURN
iptables -A PIHOLE_DNS -i wg0 -s "$WG_SUBNET" -j RETURN
iptables -A PIHOLE_DNS -j DROP

ip6tables -N PIHOLE_DNS6 2>/dev/null || ip6tables -F PIHOLE_DNS6
ip6tables -C INPUT -p udp --dport 53 -j PIHOLE_DNS6 2>/dev/null || ip6tables -I INPUT 1 -p udp --dport 53 -j PIHOLE_DNS6
ip6tables -C INPUT -p tcp --dport 53 -j PIHOLE_DNS6 2>/dev/null || ip6tables -I INPUT 1 -p tcp --dport 53 -j PIHOLE_DNS6
ip6tables -A PIHOLE_DNS6 -i lo -j RETURN
ip6tables -A PIHOLE_DNS6 -i tailscale0 -j RETURN
ip6tables -A PIHOLE_DNS6 -i wg0 -j RETURN
ip6tables -A PIHOLE_DNS6 -i "$LAN_IFACE" -s fe80::/10 -j RETURN
ip6tables -A PIHOLE_DNS6 -i "$LAN_IFACE" -s fc00::/7 -j RETURN
ip6tables -A PIHOLE_DNS6 -j DROP

# 2. Auto-DPI per-client DNS split (exempt IPs go straight to Pi-hole :53; others -> Auto-DPI :5336)
iptables -C INPUT -p udp --dport 5336 -j PIHOLE_DNS 2>/dev/null || iptables -I INPUT 1 -p udp --dport 5336 -j PIHOLE_DNS
iptables -t nat -N AUTODPI_DNS 2>/dev/null || iptables -t nat -F AUTODPI_DNS
iptables -t nat -C PREROUTING -p udp --dport 53 -j AUTODPI_DNS 2>/dev/null || iptables -t nat -I PREROUTING 1 -p udp --dport 53 -j AUTODPI_DNS

for ip in $EXEMPT_IPS; do
  iptables -t nat -A AUTODPI_DNS -s "$ip" -j RETURN
done

# Sentinel-managed exemptions file (optional, one IP per line)
if [ -f /etc/pi-netsafe-exempt.list ]; then
  while IFS= read -r ip; do
    [ -n "$ip" ] && iptables -t nat -A AUTODPI_DNS -s "$ip" -j RETURN
  done < /etc/pi-netsafe-exempt.list
fi

iptables -t nat -A AUTODPI_DNS -i "$LAN_IFACE" -s "$LAN_SUBNET" -p udp -j REDIRECT --to-ports 5336
iptables -t nat -A AUTODPI_DNS -i tailscale0 -s 100.64.0.0/10 -p udp -j REDIRECT --to-ports 5336

# 3. Bypass conntrack (CT --notrack) for direct LAN <-> Pi TCP traffic (boosts sni_splice & LAN speed)
# Leaves outbound WAN traffic tracked so Zapret's connbytes (1:6) rule continues working identically.
if [ -z "$LAN_IP" ] || [ "$LAN_IP" = "auto" ]; then
  LAN_IP="$(ip -4 -o addr show dev "$LAN_IFACE" scope global | awk '{split($4,a,"/"); print a[1]; exit}')"
fi
if [ -n "$LAN_IP" ]; then
  iptables -t raw -C PREROUTING -i "$LAN_IFACE" -s "$LAN_SUBNET" -d "$LAN_IP" -p tcp ! --dport 53 -j CT --notrack 2>/dev/null || \
    iptables -t raw -A PREROUTING -i "$LAN_IFACE" -s "$LAN_SUBNET" -d "$LAN_IP" -p tcp ! --dport 53 -j CT --notrack
  iptables -t raw -C OUTPUT -o "$LAN_IFACE" -s "$LAN_IP" -d "$LAN_SUBNET" -p tcp ! --sport 53 -j CT --notrack 2>/dev/null || \
    iptables -t raw -A OUTPUT -o "$LAN_IFACE" -s "$LAN_IP" -d "$LAN_SUBNET" -p tcp ! --sport 53 -j CT --notrack
fi
