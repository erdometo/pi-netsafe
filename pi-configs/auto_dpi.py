#!/usr/bin/env python3
"""
Pi-Zero Auto-DPI Dynamic Detector + DNS Shim + Transparent SNI/HTTP Proxy
- Listens on 127.0.0.1:5336 (between Pi-hole :53 and Unbound 127.0.0.1:5335)
- Listens on 0.0.0.0:443 (TLS SNI Proxy -> local Pi-hole :8443 OR upstream via Zapret)
- Listens on 0.0.0.0:80  (HTTP Host Proxy -> local Pi-hole :8088 OR upstream via Zapret)
- Dynamically detects ISP SNI/DPI blocks by comparing SO_MARK=0x40000000 (raw) vs Zapret TLS
"""
import asyncio
import json
import os
import random
import socket
import ssl
import struct
import time

CONFIG_PATH = "/opt/auto-dpi/config.json"
STATE_PATH = "/opt/auto-dpi/blocked_domains.json"
UNBOUND_ADDR = ("127.0.0.1", 5335)
DNS_LISTEN = ("0.0.0.0", 5336)
PIHOLE_DNS_ADDR = ("127.0.0.1", 53)
PIHOLE_HTTP = ("127.0.0.1", 8088)
PIHOLE_HTTPS = ("127.0.0.1", 8443)
BypassMark = 0x40000000

LOCAL_HOSTS = {
    "", "pi.hole", "pi.local", "pizero", "dietpi", "localhost",
    "127.0.0.1", "::1"
}
SKIP_SUFFIXES = (
    ".arpa", ".local", ".lan", ".home", ".internal", ".ts.net",
    ".cloudflare.com", ".argotunnel.com", ".tailscale.com", ".tailscale.io"
)

DEFAULT_CFG = {
    "redirect_ip": "auto",
    "upstream_sni_proxy": "",  # Empty = local Zapret; set to VPS IP for 100+ Mbps upstream proxy
    "clean_ttl_sec": 21600,
    "blocked_dns_ttl": 30,
    "pihole_http_port": 8088,
    "pihole_https_port": 8443,
    "local_hosts": []
}

cfg = dict(DEFAULT_CFG)
blocked_domains = {}   # domain -> {"ts": epoch, "ip": last_ip, "reason": str}
clean_cache = {}       # domain -> expire_epoch
probing_now = set()
probe_sem = None


def _detect_lan_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("1.1.1.1", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def load_files():
    global cfg, blocked_domains, PIHOLE_HTTP, PIHOLE_HTTPS
    os.makedirs("/opt/auto-dpi", exist_ok=True)
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                cfg.update(json.load(f))
        except Exception:
            pass
    else:
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
    if not cfg.get("redirect_ip") or cfg.get("redirect_ip") == "auto":
        cfg["redirect_ip"] = _detect_lan_ip()
    PIHOLE_HTTP = ("127.0.0.1", int(cfg.get("pihole_http_port", 8088)))
    PIHOLE_HTTPS = ("127.0.0.1", int(cfg.get("pihole_https_port", 8443)))
    LOCAL_HOSTS.add(cfg["redirect_ip"])
    LOCAL_HOSTS.add(socket.gethostname().lower())
    for h in cfg.get("local_hosts") or []:
        LOCAL_HOSTS.add(str(h).strip().lower())
    if os.path.exists(STATE_PATH):
        try:
            with open(STATE_PATH, "r", encoding="utf-8") as f:
                raw = json.load(f)
                if isinstance(raw, list):
                    blocked_domains = {str(d).lower(): {"ts": int(time.time()), "ip": "", "reason": "manual"} for d in raw}
                elif isinstance(raw, dict):
                    blocked_domains = raw
        except Exception:
            blocked_domains = {}


def save_blocked():
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(blocked_domains, f, indent=2, sort_keys=True)
    os.replace(tmp, STATE_PATH)


# ---------------- DNS Wire Helpers ----------------

def parse_qname(pkt: bytes, offset: int = 12):
    labels = []
    pos = offset
    jumped = False
    end_pos = offset
    for _ in range(64):
        if pos >= len(pkt):
            return "", offset
        ln = pkt[pos]
        if ln == 0:
            if not jumped:
                end_pos = pos + 1
            break
        if (ln & 0xC0) == 0xC0:
            if pos + 1 >= len(pkt):
                return "", offset
            ptr = ((ln & 0x3F) << 8) | pkt[pos + 1]
            if not jumped:
                end_pos = pos + 2
                jumped = True
            pos = ptr
            continue
        pos += 1
        labels.append(pkt[pos:pos + ln].decode("ascii", errors="ignore"))
        pos += ln
    return ".".join(labels).lower().rstrip("."), end_pos


def parse_question(pkt: bytes):
    if len(pkt) < 17:
        return None
    qdcount = struct.unpack("!H", pkt[4:6])[0]
    if qdcount < 1:
        return None
    qname, end_qname = parse_question_name(pkt)
    if end_qname + 4 > len(pkt):
        return None
    qtype, qclass = struct.unpack("!HH", pkt[end_qname:end_qname + 4])
    return qname, qtype, qclass, end_qname + 4


def parse_question_name(pkt: bytes):
    return parse_qname(pkt, 12)


def extract_first_a_and_cap_ttl(pkt: bytes, q_end: int, new_ttl: int = None):
    if len(pkt) <= q_end:
        return None, pkt
    ancount, nscount, arcount = struct.unpack("!HHH", pkt[6:12])
    out = bytearray(pkt)
    pos = q_end
    first_ip = None
    total_rr = ancount + nscount + arcount
    for i in range(total_rr):
        if pos >= len(out):
            break
        _, pos = parse_qname(out, pos)
        if pos + 10 > len(out):
            break
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", out[pos:pos + 10])
        if new_ttl is not None and i < ancount and rtype in (1, 5, 28):
            struct.pack_into("!I", out, pos + 4, new_ttl)
        rdata_pos = pos + 10
        if i < ancount and rtype == 1 and rdlen == 4 and rdata_pos + 4 <= len(out) and first_ip is None:
            first_ip = socket.inet_ntoa(bytes(out[rdata_pos:rdata_pos + 4]))
        pos = rdata_pos + rdlen
    return first_ip, bytes(out)


def build_synthetic_dns(query: bytes, q_end: int, qtype: int, redirect_ip: str, ttl: int = 30):
    tid = query[:2]
    flags = struct.pack("!H", 0x8180)  # QR=1, RD=1, RA=1, NOERROR
    question = query[12:q_end]
    if qtype == 1:  # A
        counts = struct.pack("!HHHH", 1, 1, 0, 0)
        ans = struct.pack("!HHHIH", 0xC00C, 1, 1, ttl, 4) + socket.inet_aton(redirect_ip)
        return tid + flags + counts + question + ans
    else:  # Empty NOERROR for AAAA (28) / HTTPS (65) / SVCB (64)
        counts = struct.pack("!HHHH", 1, 0, 0, 0)
        return tid + flags + counts + question


async def query_dns_raw(pkt: bytes, target_addr=UNBOUND_ADDR, timeout: float = 3.0) -> bytes:
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    try:
        await loop.sock_sendto(sock, pkt, target_addr)
        data = await asyncio.wait_for(loop.sock_recv(sock, 4096), timeout=timeout)
        return data
    finally:
        sock.close()


async def resolve_via_unbound(domain: str) -> str:
    tid = struct.pack("!H", random.randint(1, 65534))
    hdr = tid + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0)
    q = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.strip(".").split(".")) + b"\x00"
    pkt = hdr + q + struct.pack("!HH", 1, 1)
    resp = await query_dns_raw(pkt, UNBOUND_ADDR, timeout=3.0)
    qinfo = parse_question(resp)
    if not qinfo:
        return ""
    ip, _ = extract_first_a_and_cap_ttl(resp, qinfo[3], None)
    return ip or ""


# ---------------- TLS Probe (Raw vs Zapret) ----------------

async def test_tls_handshake(domain: str, ip: str, bypass_zapret: bool, timeout: float) -> tuple[bool, str]:
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setblocking(False)
    if bypass_zapret:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, BypassMark)
    try:
        await asyncio.wait_for(loop.sock_connect(sock, (ip, 443)), timeout=min(1.5, timeout))
    except Exception as e:
        sock.close()
        return False, f"tcp_err:{type(e).__name__}"

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(sock=sock, ssl=ctx, server_hostname=domain),
            timeout=timeout,
        )
        writer.close()
        return True, "ok"
    except Exception as e:
        try:
            sock.close()
        except Exception:
            pass
        return False, f"tls_err:{type(e).__name__}"


async def probe_domain(domain: str, ip: str):
    if domain in probing_now or not ip or ip.startswith(("0.", "127.", "10.", "192.168.", "100.")):
        return
    probing_now.add(domain)
    try:
        async with probe_sem:
            raw_ok, raw_reason = await test_tls_handshake(domain, ip, bypass_zapret=True, timeout=2.0)
            if not raw_ok and "SSLError" not in raw_reason and not raw_reason.startswith("tcp_err:ConnectionRefused"):
                # Confirm a second time so a single transient Wi-Fi/ISP packet drop never causes a false positive
                raw_ok, raw_reason = await test_tls_handshake(domain, ip, bypass_zapret=True, timeout=2.2)
            if raw_ok or "SSLError" in raw_reason or raw_reason.startswith("tcp_err:ConnectionRefused"):
                clean_cache[domain] = time.time() + cfg["clean_ttl_sec"]
                return
            # Raw TLS failed (reset or DPI blackhole timeout)! Now check if Zapret unblocks it:
            zap_ok, _ = await test_tls_handshake(domain, ip, bypass_zapret=False, timeout=3.0)
            if zap_ok:
                blocked_domains[domain] = {
                    "ts": int(time.time()),
                    "ip": ip,
                    "reason": raw_reason
                }
                save_blocked()
                print(f"[AUTO-DPI] DETECTED DPI BLOCK -> {domain} ({ip}, {raw_reason}) -> redirecting to {cfg['redirect_ip']}", flush=True)
            else:
                # Neither raw nor local Zapret succeeded (e.g. non-TLS host or pure IP block unless VPS configured)
                if cfg.get("upstream_sni_proxy"):
                    blocked_domains[domain] = {"ts": int(time.time()), "ip": ip, "reason": raw_reason}
                    save_blocked()
                else:
                    clean_cache[domain] = time.time() + 600
    finally:
        probing_now.discard(domain)


# ---------------- UDP DNS Server (127.0.0.1:5336) ----------------

class DNSShimProtocol(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        asyncio.create_task(self.handle_query(data, addr))

    async def handle_query(self, data: bytes, addr):
        qinfo = parse_question(data)
        if not qinfo:
            try:
                resp = await query_dns_raw(data, PIHOLE_DNS_ADDR)
                self.transport.sendto(resp, addr)
            except Exception:
                pass
            return

        domain, qtype, qclass, q_end = qinfo
        skip = (domain in LOCAL_HOSTS) or domain.endswith(SKIP_SUFFIXES)

        target_ip = cfg.get("upstream_sni_proxy") or cfg["redirect_ip"]
        try:
            resp = await query_dns_raw(data, PIHOLE_DNS_ADDR)
        except Exception:
            return

        # Respect Pi-hole 0.0.0.0 / NXDOMAIN blocks FIRST before any Auto-DPI rewrite!
        ans_ip, _ = extract_first_a_and_cap_ttl(resp, q_end, None)
        if ans_ip == "0.0.0.0":
            self.transport.sendto(resp, addr)
            return

        bare = domain[4:] if domain.startswith("www.") else domain
        is_blk = (domain in blocked_domains) or (bare in blocked_domains) or (("www." + bare) in blocked_domains)
        if not skip and is_blk and qclass == 1 and qtype in (1, 28, 64, 65):
            syn = build_synthetic_dns(data, q_end, qtype, target_ip, cfg["blocked_dns_ttl"])
            self.transport.sendto(syn, addr)
            return

        now = time.time()
        if skip or domain in clean_cache and clean_cache[domain] > now:
            self.transport.sendto(resp, addr)
            return

        if qtype == 1 and qclass == 1:
            ip, short_resp = extract_first_a_and_cap_ttl(resp, q_end, new_ttl=5)
            if ip and not ip.startswith(("0.", "127.", "10.", "192.168.")):
                # Wait briefly (up to 350ms) in case ISP sends an instant RST so first click works immediately!
                probe_task = asyncio.create_task(probe_domain(domain, ip))
                done, _ = await asyncio.wait({probe_task}, timeout=0.35)
                if done and domain in blocked_domains:
                    syn = build_synthetic_dns(data, q_end, 1, target_ip, cfg["blocked_dns_ttl"])
                    self.transport.sendto(syn, addr)
                    return
                self.transport.sendto(short_resp, addr)
                return
        elif qtype in (28, 64, 65) and domain not in clean_cache:
            # Cap TTL on AAAA/HTTPS while domain is unverified so browser refreshes cleanly if blocked
            _, short_resp = extract_first_a_and_cap_ttl(resp, q_end, new_ttl=5)
            self.transport.sendto(short_resp, addr)
            return

        self.transport.sendto(resp, addr)


# ---------------- Transparent TLS SNI (:443) & HTTP (:80) Proxy ----------------

def parse_tls_sni(buf: bytes) -> str:
    try:
        if len(buf) < 43 or buf[0] != 0x16:
            return ""
        pos = 5 + 4 + 2 + 32  # record hdr (5) + handshake hdr (4) + version (2) + random (32)
        if pos >= len(buf):
            return ""
        sid_len = buf[pos]
        pos += 1 + sid_len
        if pos + 2 > len(buf):
            return ""
        cs_len = struct.unpack("!H", buf[pos:pos + 2])[0]
        pos += 2 + cs_len
        if pos + 1 > len(buf):
            return ""
        comp_len = buf[pos]
        pos += 1 + comp_len
        if pos + 2 > len(buf):
            return ""
        ext_total = struct.unpack("!H", buf[pos:pos + 2])[0]
        pos += 2
        end = min(len(buf), pos + ext_total)
        while pos + 4 <= end:
            etype, elen = struct.unpack("!HH", buf[pos:pos + 4])
            pos += 4
            if etype == 0 and pos + 5 <= end:  # server_name
                sni_len = struct.unpack("!H", buf[pos + 3:pos + 5])[0]
                return buf[pos + 5:pos + 5 + sni_len].decode("ascii", errors="ignore").lower()
            pos += elen
    except Exception:
        pass
    return ""


def parse_http_host(buf: bytes) -> str:
    try:
        hdr = buf.split(b"\r\n\r\n", 1)[0].decode("latin1", errors="ignore")
        for line in hdr.split("\r\n")[1:]:
            if line.lower().startswith("host:"):
                return line.split(":", 1)[1].strip().split(":")[0].lower()
    except Exception:
        pass
    return ""


async def pipe_stream(r: asyncio.StreamReader, w: asyncio.StreamWriter):
    try:
        while True:
            chunk = await r.read(16384)
            if not chunk:
                break
            w.write(chunk)
            await w.drain()
    except Exception:
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass


async def handle_proxy_client(client_r: asyncio.StreamReader, client_w: asyncio.StreamWriter, is_tls: bool):
    try:
        first = await asyncio.wait_for(client_r.read(4096), timeout=5.0)
        if not first:
            client_w.close()
            return
        host = parse_tls_sni(first) if is_tls else parse_http_host(first)
        if host in LOCAL_HOSTS or host.endswith(".ts.net"):
            dst = PIHOLE_HTTPS if is_tls else PIHOLE_HTTP
        else:
            vps = cfg.get("upstream_sni_proxy", "").strip()
            if vps:
                dst = (vps, 443 if is_tls else 80)
            else:
                ip = await resolve_via_unbound(host)
                if not ip or ip in ("192.168.1.9", "127.0.0.1", "0.0.0.0"):
                    client_w.close()
                    return
                dst = (ip, 443 if is_tls else 80)

        up_r, up_w = await asyncio.wait_for(asyncio.open_connection(*dst), timeout=6.0)
        up_w.write(first)
        await up_w.drain()
        await asyncio.gather(pipe_stream(client_r, up_w), pipe_stream(up_r, client_w))
    except Exception:
        try:
            client_w.close()
        except Exception:
            pass


async def main():
    global probe_sem
    load_files()
    probe_sem = asyncio.Semaphore(4)
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(DNSShimProtocol, local_addr=DNS_LISTEN)
    if os.path.exists("/opt/auto-dpi/sni_splice"):
        print(f"[AUTO-DPI] Ready (DNS-only; sni_splice owns :80/:443): DNS {DNS_LISTEN} | {len(blocked_domains)} cached blocked domains", flush=True)
        await asyncio.Event().wait()
    else:
        srv443 = await asyncio.start_server(lambda r, w: handle_proxy_client(r, w, True), "0.0.0.0", 443)
        srv80 = await asyncio.start_server(lambda r, w: handle_proxy_client(r, w, False), "0.0.0.0", 80)
        print(f"[AUTO-DPI] Ready: DNS {DNS_LISTEN} -> Unbound {UNBOUND_ADDR} | Proxy :80/:443 | {len(blocked_domains)} cached blocked domains", flush=True)
        async with srv443, srv80:
            await asyncio.gather(srv443.serve_forever(), srv80.serve_forever())


if __name__ == "__main__":
    asyncio.run(main())
