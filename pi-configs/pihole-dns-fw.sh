#!/bin/sh
# Restrict Pi-hole DNS (:53) strictly to local, LAN (192.168.1.0/24), Tailscale (tailscale0), and WireGuard (wg0)
iptables -N PIHOLE_DNS 2>/dev/null || iptables -F PIHOLE_DNS
iptables -C INPUT -p udp --dport 53 -j PIHOLE_DNS 2>/dev/null || iptables -I INPUT 1 -p udp --dport 53 -j PIHOLE_DNS
iptables -C INPUT -p tcp --dport 53 -j PIHOLE_DNS 2>/dev/null || iptables -I INPUT 1 -p tcp --dport 53 -j PIHOLE_DNS
iptables -A PIHOLE_DNS -i lo -j RETURN
iptables -A PIHOLE_DNS -i eth0 -s 192.168.1.0/24 -j RETURN
iptables -A PIHOLE_DNS -i tailscale0 -s 100.64.0.0/10 -j RETURN
iptables -A PIHOLE_DNS -i wg0 -s 10.66.66.0/24 -j RETURN
iptables -A PIHOLE_DNS -j DROP

ip6tables -N PIHOLE_DNS6 2>/dev/null || ip6tables -F PIHOLE_DNS6
ip6tables -C INPUT -p udp --dport 53 -j PIHOLE_DNS6 2>/dev/null || ip6tables -I INPUT 1 -p udp --dport 53 -j PIHOLE_DNS6
ip6tables -C INPUT -p tcp --dport 53 -j PIHOLE_DNS6 2>/dev/null || ip6tables -I INPUT 1 -p tcp --dport 53 -j PIHOLE_DNS6
ip6tables -A PIHOLE_DNS6 -i lo -j RETURN
ip6tables -A PIHOLE_DNS6 -i tailscale0 -j RETURN
ip6tables -A PIHOLE_DNS6 -i wg0 -j RETURN
ip6tables -A PIHOLE_DNS6 -i eth0 -s fe80::/10 -j RETURN
ip6tables -A PIHOLE_DNS6 -i eth0 -s fc00::/7 -j RETURN
ip6tables -A PIHOLE_DNS6 -j DROP

# Auto-DPI per-client DNS split: exempt MY-PC (192.168.1.6 / 100.64.0.20), redirect others to Auto-DPI :5336
iptables -C INPUT -p udp --dport 5336 -j PIHOLE_DNS 2>/dev/null || iptables -I INPUT 1 -p udp --dport 5336 -j PIHOLE_DNS
iptables -t nat -N AUTODPI_DNS 2>/dev/null || iptables -t nat -F AUTODPI_DNS
iptables -t nat -C PREROUTING -p udp --dport 53 -j AUTODPI_DNS 2>/dev/null || iptables -t nat -I PREROUTING 1 -p udp --dport 53 -j AUTODPI_DNS
iptables -t nat -A AUTODPI_DNS -s 192.168.1.6 -j RETURN
iptables -t nat -A AUTODPI_DNS -s 100.64.0.20 -j RETURN
iptables -t nat -A AUTODPI_DNS -i eth0 -s 192.168.1.0/24 -p udp -j REDIRECT --to-ports 5336
iptables -t nat -A AUTODPI_DNS -i tailscale0 -s 100.64.0.0/10 -p udp -j REDIRECT --to-ports 5336
