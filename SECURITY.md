# Security Policy

## Best Practices for Running Pi-Zero Sentinel
1. **Never Expose Raw Port `53` Publicly on IPv6:** Keep `pihole-dns-fw.service` enabled so `PIHOLE_DNS` and `PIHOLE_DNS6` restrict DNS strictly to LAN, Tailscale, and WireGuard.
2. **Protect Sentinel (`:8080`) Externally:** Never port-forward `:8080` directly to the public internet. Always access it remotely through **Cloudflare Zero Trust Access** (Email OTP / IdP) or **Tailscale**.
3. **Secrets Storage:** API keys (Gemini, Cloudflare DDNS, Telegram) are stored locally in `/opt/pi-agent/pi_agent.db` and masked in UI responses. Keep `/opt/pi-agent/.mqtt_creds` and `/etc/cloudflared/token` at `chmod 600`.

## Reporting a Vulnerability
If you discover a security issue in Sentinel or any script in this repository, please open a private security advisory on GitHub rather than a public issue.
