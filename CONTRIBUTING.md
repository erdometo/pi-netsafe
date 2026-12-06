# Contributing to Pi-Zero Sentinel

Contributions, bug reports, and ISP-specific Zapret profiles are very welcome!

## How You Can Help
- **ISP-Specific Zapret Profiles:** Share tested `nfqws` flags for your ISP in `docs/` or via Pull Request.
- **Router Guides:** Add IPv6 DHCPv6 / Firewall setup notes for other common ISP routers (Huawei, TP-Link, Keenetic, OpenWrt, etc.).
- **Sentinel UI & Tools:** Keep `pi-configs/agent_server.py` **zero external pip dependencies** (Python 3 standard library only) and under **25 MB RAM** so it runs smoothly on a 475 MB Raspberry Pi Zero.

## Before Opening a PR
1. Run `python3 -m py_compile pi-configs/agent_server.py pi-configs/auto_dpi.py` to verify zero syntax errors.
2. Never commit real API keys, tokens, public IPs, personal domains, or real MAC addresses.
3. Test any firewall or systemd changes cleanly without disrupting Pi-hole DNS (`:53`).
