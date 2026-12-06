#!/bin/sh
# Zapret v1.1.0 Asymmetric DPI Bypass Gateway for Turkcell Superonline
modprobe nf_conntrack 2>/dev/null || true
modprobe nfnetlink_queue 2>/dev/null || true
modprobe xt_NFQUEUE 2>/dev/null || true
modprobe xt_connbytes 2>/dev/null || true
modprobe xt_multiport 2>/dev/null || true
modprobe xt_owner 2>/dev/null || true

case "$1" in
  start)
    sysctl -w net.netfilter.nf_conntrack_tcp_be_liberal=1 >/dev/null 2>&1 || true
    killall nfqws 2>/dev/null || true
    /opt/zapret/nfqws --daemon --qnum=200 --uid=0:0 \
      --dpi-desync=multidisorder \
      --dpi-desync-split-pos=2,midsld \
      --dpi-desync-split-seqovl=1

    iptables -t mangle -D OUTPUT -m owner --uid-owner _apt -p tcp --dport 80 -j MARK --set-mark 0x40000000/0x40000000 2>/dev/null || true
    iptables -t mangle -D OUTPUT -m owner --uid-owner _apt -p tcp -m multiport --dports 80,443 -j MARK --set-mark 0x40000000/0x40000000 2>/dev/null || true
    iptables -t mangle -I OUTPUT -m owner --uid-owner _apt -p tcp -m multiport --dports 80,443 -j MARK --set-mark 0x40000000/0x40000000

    iptables -t mangle -D POSTROUTING -p tcp -m multiport --dports 80,443 -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:6 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 200 --queue-bypass 2>/dev/null || true
    iptables -t mangle -I POSTROUTING -p tcp -m multiport --dports 80,443 -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:6 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 200 --queue-bypass
    iptables -P FORWARD ACCEPT 2>/dev/null || true
    ;;
  stop)
    iptables -t mangle -D OUTPUT -m owner --uid-owner _apt -p tcp -m multiport --dports 80,443 -j MARK --set-mark 0x40000000/0x40000000 2>/dev/null || true
    iptables -t mangle -D OUTPUT -m owner --uid-owner _apt -p tcp --dport 80 -j MARK --set-mark 0x40000000/0x40000000 2>/dev/null || true
    iptables -t mangle -D POSTROUTING -p tcp -m multiport --dports 80,443 -m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:6 -m mark ! --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 200 --queue-bypass 2>/dev/null || true
    killall nfqws 2>/dev/null || true
    ;;
esac
