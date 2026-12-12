#!/usr/bin/env python3
"""
Pi-Zero Sentinel v2 (2026.12) — AI Agent Harness, LAN/WoL Manager, Auto-DPI Controller,
Pi-hole Analytics, MQTT Automation Engine & MCP Server.
Lightweight (<20 MB RAM), zero external pip dependencies, designed for Raspberry Pi Zero (ARMv6).
"""

import json
import os
import re
import socket
import sqlite3
import ssl
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DB_PATH = "/opt/pi-agent/pi_agent.db"
MQTT_CREDS_PATH = "/opt/pi-agent/.mqtt_creds"
NETSAFE_CONF = "/etc/pi-netsafe.conf"
EXEMPT_LIST_PATH = "/etc/pi-netsafe-exempt.list"
PIHOLE_TOML = "/etc/pihole/pihole.toml"
PIHOLE_LEASES = "/etc/pihole/dhcp.leases"
PIHOLE_FTL_DB = "/etc/pihole/pihole-FTL.db"
AUTODPI_BLOCKED = "/opt/auto-dpi/blocked_domains.json"
AUTODPI_CONFIG = "/opt/auto-dpi/config.json"
DNS_FW_SCRIPT = "/usr/local/sbin/pihole-dns-fw.sh"


def _load_netsafe_conf():
    out = {}
    if os.path.exists(NETSAFE_CONF):
        try:
            for line in open(NETSAFE_CONF, "r", encoding="utf-8"):
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
        except Exception:
            pass
    return out


_CONF = _load_netsafe_conf()
PORT = int(_CONF.get("SENTINEL_PORT", "8080"))
MQTT_HOST = _CONF.get("MQTT_HOST", "127.0.0.1")
MQTT_PORT = int(_CONF.get("MQTT_PORT", "1883"))
PIHOLE_HTTP_PORT = int(_CONF.get("PIHOLE_HTTP_PORT", "8088"))

DEFAULT_LAPTOP_MAC = ""
LAPTOP_FALLBACK_MAC = ""

CORE_SERVICES = [
    "pihole-FTL", "unbound", "auto-dpi", "sni-splice", "zapret-gateway",
    "pihole-dns-fw", "tailscaled", "cloudflared", "mosquitto", "pi-agent",
    "wg-quick@wg0"
]

LAST_SVC_STATE = {}

MAX_MQTT_LOG = 50
RECENT_MQTT = deque(maxlen=MAX_MQTT_LOG)
MQTT_LOCK = threading.Lock()
DB_LOCK = threading.Lock()


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with DB_LOCK:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                topic_filter TEXT NOT NULL,
                condition_val TEXT DEFAULT '',
                action_type TEXT NOT NULL,
                action_target TEXT NOT NULL,
                action_payload TEXT DEFAULT '',
                enabled INTEGER DEFAULT 1,
                triggered_count INTEGER DEFAULT 0,
                last_triggered TEXT DEFAULT 'Never'
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS chat_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT,
                role TEXT,
                content TEXT,
                tools_used TEXT DEFAULT ''
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS metrics_history (
                ts INTEGER PRIMARY KEY,
                cpu_temp REAL,
                ram_pct REAL,
                ping4_ms REAL,
                ping6_ms REAL
            )
        """)
        defaults = {
            "llm_provider": "gemini",
            "llm_model": "gemini-2.5-flash",
            "llm_api_key": "",
            "llm_base_url": "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
            "ollama_url": "http://127.0.0.1:11434/v1/chat/completions",
            "ollama_model": "qwen2.5:7b",
            "telegram_bot_token": "",
            "telegram_chat_id": "",
            "laptop_mac": DEFAULT_LAPTOP_MAC,
            "lan_broadcast": "",
            "cf_tunnel_url": "",
            "cf_ddns_enabled": "0",
            "cf_api_token": "",
            "cf_zone_id": "",
            "cf_record_name": "",
            "cf_last_ipv6": "",
            "cf_last_status": "Not configured",
        }
        for k, v in defaults.items():
            c.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, v))

        # Upgrade old Wi-Fi MAC to new RTL8153 Ethernet MAC if still on old default
        c.execute("UPDATE settings SET value=? WHERE key='laptop_mac' AND UPPER(value)=?",
                  (DEFAULT_LAPTOP_MAC, LAPTOP_FALLBACK_MAC))
        c.execute("UPDATE rules SET action_target=? WHERE topic_filter='home/pc/wake' AND UPPER(action_target)=?",
                  (DEFAULT_LAPTOP_MAC, LAPTOP_FALLBACK_MAC))

        c.execute("SELECT COUNT(*) FROM rules")
        if c.fetchone()[0] == 0:
            c.execute("""
                INSERT INTO rules (name, topic_filter, condition_val, action_type, action_target, action_payload, enabled)
                VALUES (?, ?, ?, ?, ?, ?, 1)
            """, (
                "Wake Laptop on MQTT Command",
                "home/pc/wake",
                "1",
                "wol",
                DEFAULT_LAPTOP_MAC,
                "Wake-on-LAN triggered via MQTT"
            ))
            c.execute("""
                INSERT INTO rules (name, topic_filter, condition_val, action_type, action_target, action_payload, enabled)
                VALUES (?, ?, ?, ?, ?, ?, 1)
            """, (
                "Heartbeat Echo Responder",
                "home/ping",
                "",
                "mqtt_pub",
                "home/pong",
                "PiZero-2026-Alive"
            ))
        conn.commit()
        conn.close()


def get_settings(mask_secrets=False):
    with DB_LOCK:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("SELECT key, value FROM settings")
        rows = dict(c.fetchall())
        conn.close()
    if mask_secrets:
        for sk in ("llm_api_key", "telegram_bot_token", "cf_api_token"):
            val = rows.get(sk, "")
            if val:
                rows[sk + "_set"] = True
                rows[sk] = ("•" * 8) + val[-4:] if len(val) > 4 else "••••"
            else:
                rows[sk + "_set"] = False
    return rows


def update_settings(new_settings: dict):
    with DB_LOCK:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        for k, v in new_settings.items():
            if k.endswith("_set"):
                continue
            val = str(v)
            # Don't overwrite real secret with masked placeholder
            if k in ("llm_api_key", "telegram_bot_token", "cf_api_token") and val.startswith("••••"):
                continue
            c.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (str(k), val))
        conn.commit()
        conn.close()


def sh(cmd, timeout=8):
    try:
        res = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        out = (res.stdout or "") + (res.stderr or "")
        return out.strip()
    except Exception as e:
        return f"Error: {e}"


# =====================================================================
# Pure-Python Lightweight MQTT 3.1.1 Client
# =====================================================================
class MiniMQTTClient:
    def __init__(self, host=MQTT_HOST, port=MQTT_PORT):
        self.host = host
        self.port = port
        self.sock = None
        self.lock = threading.Lock()
        self.running = True

    @staticmethod
    def _load_creds():
        try:
            if os.path.exists(MQTT_CREDS_PATH):
                lines = open(MQTT_CREDS_PATH, "r", encoding="utf-8").read().splitlines()
                if len(lines) >= 2 and lines[0].strip():
                    return lines[0].strip(), lines[1].strip()
        except Exception:
            pass
        return None, None

    @staticmethod
    def _encode_rem_len(length):
        out = bytearray()
        while True:
            digit = length % 128
            length //= 128
            if length > 0:
                digit |= 0x80
            out.append(digit)
            if length == 0:
                break
        return bytes(out)

    @staticmethod
    def _encode_str(s: str):
        b = s.encode("utf-8")
        return struct.pack("!H", len(b)) + b

    def _send_packet(self, pkt: bytes):
        with self.lock:
            if self.sock:
                self.sock.sendall(pkt)

    def publish(self, topic: str, payload: str):
        t_bytes = self._encode_str(topic)
        p_bytes = payload.encode("utf-8")
        rem = self._encode_rem_len(len(t_bytes) + len(p_bytes))
        pkt = b"\x30" + rem + t_bytes + p_bytes
        try:
            self._send_packet(pkt)
            return True
        except Exception:
            return False

    def _connect_and_sub(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(30)
        s.connect((self.host, self.port))
        user, pwd = self._load_creds()
        flags = 0x02
        payload = self._encode_str("pi-zero-sentinel")
        if user and pwd:
            flags |= 0xC0
            payload += self._encode_str(user) + self._encode_str(pwd)
        var_hdr = self._encode_str("MQTT") + bytes([4, flags]) + struct.pack("!H", 60)
        conn_pkt = b"\x10" + self._encode_rem_len(len(var_hdr) + len(payload)) + var_hdr + payload
        s.sendall(conn_pkt)
        s.recv(4)
        sub_payload = self._encode_str("#") + b"\x00"
        sub_var = struct.pack("!H", 1)
        sub_pkt = b"\x82" + self._encode_rem_len(len(sub_var) + len(sub_payload)) + sub_var + sub_payload
        s.sendall(sub_pkt)
        with self.lock:
            self.sock = s
        return s

    def _read_exact(self, s, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = s.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("EOF")
            buf.extend(chunk)
        return bytes(buf)

    def loop_forever(self):
        last_ping = time.time()
        while self.running:
            try:
                s = self._connect_and_sub()
                s.settimeout(5)
                while self.running:
                    if time.time() - last_ping > 40:
                        self._send_packet(b"\xc0\x00")
                        last_ping = time.time()
                    try:
                        hdr = s.recv(1)
                        if not hdr:
                            raise ConnectionError("Closed")
                    except socket.timeout:
                        continue
                    ptype = hdr[0] >> 4
                    mult, rem_len = 1, 0
                    while True:
                        b = self._read_exact(s, 1)[0]
                        rem_len += (b & 127) * mult
                        mult *= 128
                        if (b & 128) == 0:
                            break
                    body = self._read_exact(s, rem_len) if rem_len > 0 else b""
                    if ptype == 3 and len(body) >= 2:
                        tlen = struct.unpack("!H", body[:2])[0]
                        topic = body[2:2 + tlen].decode("utf-8", errors="replace")
                        idx = 2 + tlen
                        qos = (hdr[0] >> 1) & 0x03
                        if qos > 0:
                            idx += 2
                        payload = body[idx:].decode("utf-8", errors="replace")
                        self._on_message(topic, payload)
            except Exception:
                with self.lock:
                    if self.sock:
                        try:
                            self.sock.close()
                        except Exception:
                            pass
                        self.sock = None
                time.sleep(3)

    def _on_message(self, topic: str, payload: str):
        ts = time.strftime("%H:%M:%S")
        with MQTT_LOCK:
            RECENT_MQTT.appendleft({"ts": ts, "topic": topic, "payload": payload})
        threading.Thread(target=evaluate_rules, args=(topic, payload), daemon=True).start()


mqtt_bus = MiniMQTTClient()


def mqtt_topic_matches(pattern: str, topic: str) -> bool:
    if pattern == "#" or pattern == topic:
        return True
    p_parts = pattern.split("/")
    t_parts = topic.split("/")
    for i, p in enumerate(p_parts):
        if p == "#":
            return True
        if i >= len(t_parts):
            return False
        if p != "+" and p != t_parts[i]:
            return False
    return len(p_parts) == len(t_parts)


def evaluate_rules(topic: str, payload: str):
    with DB_LOCK:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("SELECT id, name, topic_filter, condition_val, action_type, action_target, action_payload FROM rules WHERE enabled=1")
        rules = c.fetchall()
        conn.close()
    for r in rules:
        rid, name, tfilter, cond, act_type, act_target, act_payload = r
        if not mqtt_topic_matches(tfilter, topic):
            continue
        if cond and cond.strip() != "" and cond.strip() != payload.strip():
            continue
        try:
            if act_type == "wol":
                send_wol_packet(act_target or DEFAULT_LAPTOP_MAC)
            elif act_type == "mqtt_pub":
                mqtt_bus.publish(act_target, act_payload or "triggered")
            elif act_type == "shell":
                sh(act_target, timeout=10)
            with DB_LOCK:
                conn = sqlite3.connect(DB_PATH)
                conn.execute("UPDATE rules SET triggered_count = triggered_count + 1, last_triggered = ? WHERE id = ?",
                             (time.strftime("%Y-%m-%d %H:%M:%S"), rid))
                conn.commit()
                conn.close()
        except Exception:
            pass


# =====================================================================
# Core Tools (Used by UI, Gemini AI, Edge Router & MCP)
# =====================================================================
def _detect_lan_iface():
    cfg_if = _CONF.get("LAN_IFACE", "auto")
    if cfg_if and cfg_if != "auto":
        return cfg_if
    iface = sh("ip -4 route show default | awk '{print $5; exit}'", timeout=3)
    return iface or "eth0"


def _detect_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("1.1.1.1", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def _detect_broadcast():
    b = get_settings().get("lan_broadcast", "").strip() or _CONF.get("LAN_BROADCAST", "")
    if b and b != "auto":
        return b
    iface = _detect_lan_iface()
    out = sh(f"ip -4 -o addr show dev {iface} | awk '{{for(i=1;i<=NF;i++) if($i==\"brd\") print $(i+1)}}' | head -n 1", timeout=3)
    return out or "255.255.255.255"


def _send_raw_magic(mac_address: str, broadcast_ip: str = ""):
    clean = re.sub(r"[^0-9a-fA-F]", "", mac_address)
    if len(clean) != 12:
        return None
    pkt = b"\xff" * 6 + bytes.fromhex(clean) * 16
    bcast = broadcast_ip or _detect_broadcast()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    if bcast and bcast != "255.255.255.255":
        s.sendto(pkt, (bcast, 9))
    s.sendto(pkt, ("255.255.255.255", 9))
    s.close()
    return ":".join(clean[i:i + 2] for i in range(0, 12, 2)).upper()


def send_wol_packet(target: str = ""):
    target = (target or "").strip()
    if not target:
        target = get_settings().get("laptop_mac", "").strip()
    if not target:
        return {"status": "error", "message": "No MAC address specified. Set Primary WoL MAC in Settings or pick a device."}
    # Resolve device name -> MAC if not already a MAC
    if len(re.sub(r"[^0-9a-fA-F]", "", target)) != 12:
        devs = tool_lan_devices().get("devices", [])
        low = target.lower()
        for d in devs:
            if low in d["name"].lower():
                target = d["mac"]
                break
    try:
        bcast = _detect_broadcast()
        primary = _send_raw_magic(target, bcast)
        if not primary:
            return {"status": "error", "message": f"Invalid MAC or unknown device: {target}"}
        return {"status": "ok", "sent_to": [primary], "broadcast": f"{bcast}:9"}
    except Exception as e:
        return {"status": "error", "message": str(e)}


def tool_lan_devices():
    pinned = {}
    if os.path.exists(PIHOLE_TOML):
        try:
            for line in open(PIHOLE_TOML, "r", encoding="utf-8"):
                if line.lstrip().startswith("#"):
                    continue
                m = re.search(r'"([0-9A-Fa-f:]{17}),(\d+\.\d+\.\d+\.\d+),([^",]+)', line)
                if m:
                    mac = m.group(1).upper()
                    pinned[mac] = {"mac": mac, "ip": m.group(2), "name": m.group(3), "pinned": True}
        except Exception:
            pass

    leases = {}
    if os.path.exists(PIHOLE_LEASES):
        try:
            for line in open(PIHOLE_LEASES, "r", encoding="utf-8"):
                parts = line.split()
                if len(parts) >= 4:
                    mac = parts[1].upper()
                    leases[mac] = {"mac": mac, "ip": parts[2], "name": parts[3] if parts[3] != "*" else "unknown"}
        except Exception:
            pass

    arp = {}
    neigh_out = sh("ip -4 neigh show", timeout=4)
    for line in neigh_out.splitlines():
        m = re.match(r"(\d+\.\d+\.\d+\.\d+)\s+dev\s+\S+\s+lladdr\s+([0-9a-f:]+)\s+(\S+)", line, re.I)
        if m:
            mac = m.group(2).upper()
            arp[mac] = {"ip": m.group(1), "state": m.group(3)}

    all_macs = set(pinned.keys()) | set(leases.keys()) | set(arp.keys())
    local_ip = _detect_local_ip()
    devices = []
    for mac in all_macs:
        p = pinned.get(mac)
        l = leases.get(mac)
        a = arp.get(mac)
        name = (p["name"] if p else (l["name"] if l else "unknown"))
        ip = (p["ip"] if p else (l["ip"] if l else (a["ip"] if a else "")))
        state = a["state"] if a else "OFFLINE"
        online = state in ("REACHABLE", "DELAY", "STALE", "PROBE")
        if ip and ip == local_ip:
            online = True
            state = "LOCAL"
        devices.append({
            "name": name,
            "ip": ip,
            "mac": mac,
            "pinned": bool(p),
            "online": online,
            "state": state,
            "wol_capable": bool(mac and ip != local_ip)
        })

    def ip_sort_key(d):
        try:
            return (0 if d["pinned"] else 1, [int(x) for x in d["ip"].split(".")])
        except Exception:
            return (2, [999, 999, 999, 999])

    devices.sort(key=ip_sort_key)
    return {"count": len(devices), "pinned_count": sum(1 for d in devices if d["pinned"]), "devices": devices}


def _tls_probe(domain: str, bypass_zapret: bool = False, timeout: float = 3.5):
    t0 = time.monotonic()
    try:
        ip = socket.gethostbyname(domain)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        if bypass_zapret:
            try:
                s.setsockopt(socket.SOL_SOCKET, 36, 0x40000000)  # SO_MARK
            except Exception:
                pass
        s.connect((ip, 443))
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with ctx.wrap_socket(s, server_hostname=domain):
            return True, round((time.monotonic() - t0) * 1000, 1), ""
    except Exception as e:
        return False, round((time.monotonic() - t0) * 1000, 1), str(e)[:80]


def tool_auto_dpi(action="status", domain=""):
    svc = sh("systemctl is-active auto-dpi 2>/dev/null") or "unknown"
    data_map = {}
    if os.path.exists(AUTODPI_BLOCKED):
        try:
            raw = json.load(open(AUTODPI_BLOCKED, "r", encoding="utf-8"))
            if isinstance(raw, dict):
                data_map = {str(k).lower(): v for k, v in raw.items()}
            elif isinstance(raw, list):
                data_map = {str(x).lower(): {"ts": int(time.time()), "ip": "", "reason": "manual"} for x in raw}
        except Exception:
            pass
    domains = sorted(data_map.keys())

    domain = re.sub(r"[^a-zA-Z0-9.-]", "", (domain or "").strip().lower())
    if action == "probe" and domain:
        raw_ok, raw_ms, raw_err = _tls_probe(domain, bypass_zapret=True)
        zap_ok, zap_ms, zap_err = _tls_probe(domain, bypass_zapret=False)
        verdict = "OPEN" if raw_ok else ("DPI_BLOCKED" if zap_ok else "UNREACHABLE")
        return {
            "domain": domain, "verdict": verdict,
            "raw_ok": raw_ok, "raw_ms": raw_ms, "raw_err": raw_err,
            "zapret_ok": zap_ok, "zapret_ms": zap_ms, "zapret_err": zap_err,
            "in_list": domain in data_map
        }
    if action == "add" and domain:
        if domain not in data_map:
            data_map[domain] = {"ts": int(time.time()), "ip": "", "reason": "manual"}
            try:
                os.makedirs(os.path.dirname(AUTODPI_BLOCKED), exist_ok=True)
                with open(AUTODPI_BLOCKED, "w", encoding="utf-8") as f:
                    json.dump(data_map, f, indent=2, sort_keys=True)
                sh("systemctl restart auto-dpi", timeout=8)
                domains = sorted(data_map.keys())
                return {"status": "added", "domain": domain, "count": len(domains), "domains": domains}
            except Exception as e:
                return {"status": "error", "message": str(e)}
        return {"status": "exists", "domain": domain, "count": len(domains), "domains": domains}

    if action == "remove" and domain:
        if domain in data_map:
            del data_map[domain]
            try:
                with open(AUTODPI_BLOCKED, "w", encoding="utf-8") as f:
                    json.dump(data_map, f, indent=2, sort_keys=True)
                sh("systemctl restart auto-dpi", timeout=8)
                domains = sorted(data_map.keys())
                return {"status": "removed", "domain": domain, "count": len(domains), "domains": domains}
            except Exception as e:
                return {"status": "error", "message": str(e)}
        return {"status": "not_found", "domain": domain, "count": len(domains), "domains": domains}

    return {"service": svc, "count": len(domains), "domains": domains}


def tool_pihole_analytics(hours=24):
    res = {"hours": hours, "top_blocked": [], "top_clients": [], "total_queries": 0, "blocked_queries": 0, "block_pct": 0.0}
    if not os.path.exists(PIHOLE_FTL_DB):
        return res
    try:
        since = int(time.time()) - int(hours) * 3600
        # Build IP -> friendly name map
        ip_map = {d["ip"]: d["name"] for d in tool_lan_devices().get("devices", []) if d.get("ip") and d.get("name") != "unknown"}
        conn = sqlite3.connect(f"file:{PIHOLE_FTL_DB}?mode=ro", uri=True, timeout=5)
        c = conn.cursor()
        c.execute("SELECT COUNT(*), SUM(CASE WHEN status IN (1,4,5,6,7,8,9,10,11) THEN 1 ELSE 0 END) FROM queries WHERE timestamp >= ?", (since,))
        row = c.fetchone()
        total = row[0] or 0
        blocked = row[1] or 0
        res["total_queries"] = total
        res["blocked_queries"] = blocked
        res["block_pct"] = round((blocked / total) * 100, 1) if total else 0.0

        c.execute("""
            SELECT domain, COUNT(*) AS cnt FROM queries
            WHERE timestamp >= ? AND status IN (1,4,5,6,7,8,9,10,11)
            GROUP BY domain ORDER BY cnt DESC LIMIT 10
        """, (since,))
        res["top_blocked"] = [{"domain": r[0], "count": r[1]} for r in c.fetchall()]

        c.execute("""
            SELECT client, COUNT(*) AS cnt,
                   SUM(CASE WHEN status IN (1,4,5,6,7,8,9,10,11) THEN 1 ELSE 0 END) AS blk
            FROM queries WHERE timestamp >= ?
            GROUP BY client ORDER BY cnt DESC LIMIT 10
        """, (since,))
        res["top_clients"] = [
            {"client": r[0], "name": ip_map.get(r[0], r[0]), "count": r[1], "blocked": r[2] or 0}
            for r in c.fetchall()
        ]
        conn.close()
    except Exception as e:
        res["error"] = str(e)
    return res


def tool_health_audit():
    services = {}
    for svc in CORE_SERVICES:
        services[svc] = sh(f"systemctl is-active {svc} 2>/dev/null") or "inactive"
    healthy_count = sum(1 for v in services.values() if v == "active")

    # IPv6 & link speed (auto-detected LAN interface)
    iface = _detect_lan_iface()
    ipv6_addr = sh(f"ip -6 -o addr show dev {iface} scope global | awk '{{print $4}}' | head -n 1")
    eth_speed = sh(f"cat /sys/class/net/{iface}/speed 2>/dev/null")
    usb_speed = sh("lsusb -t 2>/dev/null | grep -E 'dm9601|r8152|cdc_ether' | head -n 1")

    tel = tool_get_system_telemetry()
    mem = tel.get("memory", {})
    anomalies = []
    for svc, st in services.items():
        if st != "active":
            anomalies.append(f"Service `{svc}` is `{st}`")
    if not ipv6_addr:
        anomalies.append("No global IPv6 address on eth0")
    if mem.get("available_mb", 999) < 60:
        anomalies.append(f"Low available RAM: {mem.get('available_mb')} MB")
    if "12M" in usb_speed:
        anomalies.append("USB 1.1 (12 Mbps) NIC bottleneck active — awaiting RTL8153 upgrade")

    return {
        "services": services,
        "healthy_count": healthy_count,
        "total_services": len(CORE_SERVICES),
        "ipv6_global": ipv6_addr or "None",
        "eth_speed_mbps": eth_speed or "unknown",
        "usb_nic": usb_speed or "unknown",
        "anomalies": anomalies,
        "status": "HEALTHY" if not anomalies else "WARNING"
    }


def tool_get_system_telemetry():
    temp = sh("vcgencmd measure_temp 2>/dev/null || cat /sys/class/thermal/thermal_zone0/temp")
    if temp.isdigit():
        temp = f"{int(temp)/1000:.1f}'C"
    elif "temp=" in temp:
        temp = temp.replace("temp=", "")
    arm_clk = sh("vcgencmd measure_clock arm 2>/dev/null")
    if "=" in arm_clk:
        try:
            arm_clk = f"{int(arm_clk.split('=')[1]) // 1_000_000} MHz"
        except Exception:
            pass
    volts = sh("vcgencmd measure_volts core 2>/dev/null").replace("volt=", "")
    throttled = sh("vcgencmd get_throttled 2>/dev/null").replace("throttled=", "")
    mem_raw = sh("free -m")
    mem_info = {}
    for line in mem_raw.splitlines():
        if line.startswith("Mem:"):
            p = line.split()
            mem_info = {"total_mb": int(p[1]), "used_mb": int(p[2]), "free_mb": int(p[3]), "available_mb": int(p[6])}
        elif line.startswith("Swap:"):
            p = line.split()
            mem_info["swap_total_mb"] = int(p[1])
            mem_info["swap_used_mb"] = int(p[2])
    df_raw = sh("df -h / | tail -n 1").split()
    disk = {"size": df_raw[1], "used": df_raw[2], "avail": df_raw[3], "percent": df_raw[4]} if len(df_raw) >= 5 else {}
    uptime = sh("uptime -p")
    load = sh("cat /proc/loadavg").split()[:3]
    cc = sh("sysctl -n net.ipv4.tcp_congestion_control")
    zapret = sh("systemctl is-active zapret-gateway 2>/dev/null || echo inactive")
    ipv6 = sh(f"ip -6 -o addr show dev {_detect_lan_iface()} scope global | awk '{{print $4}}' | head -n 1")
    return {
        "hostname": socket.gethostname(),
        "cpu_temp": temp,
        "arm_clock": arm_clk,
        "core_voltage": volts,
        "throttled_state": throttled,
        "load_avg": " ".join(load),
        "uptime": uptime,
        "memory": mem_info,
        "disk_root": disk,
        "tcp_congestion_control": cc,
        "zapret_nfqws_gateway": zapret,
        "ipv6_global": ipv6 or "None"
    }


def tool_pihole_control(action="status", domain=""):
    if action == "status":
        out = sh("pihole status 2>/dev/null")
        unbound = sh("systemctl is-active unbound 2>/dev/null")
        summary = {"pihole_status": out, "unbound_dnssec_service": unbound}
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{PIHOLE_HTTP_PORT}/api/stats/summary", timeout=3) as r:
                data = json.loads(r.read().decode("utf-8"))
                q = data.get("queries", {})
                g = data.get("gravity", {})
                summary["dns_queries_today"] = q.get("total", 0)
                summary["ads_blocked_today"] = q.get("blocked", 0)
                summary["ads_percentage_today"] = round(q.get("percent_blocked", 0), 2)
                summary["domains_being_blocked"] = g.get("domains_being_blocked", 0)
        except Exception:
            pass
        return summary
    elif action == "block" and domain:
        clean = re.sub(r"[^a-zA-Z0-9.-]", "", domain)
        return {"action": "block", "domain": clean, "output": sh(f"pihole -b {clean}")}
    elif action == "unblock" and domain:
        clean = re.sub(r"[^a-zA-Z0-9.-]", "", domain)
        return {"action": "unblock", "domain": clean, "output": sh(f"pihole -b -d {clean}")}
    return {"error": "Invalid action or missing domain"}


def tool_mqtt_publish(topic: str, payload: str):
    ok = mqtt_bus.publish(topic, payload)
    return {"status": "published" if ok else "failed", "topic": topic, "payload": payload}


def tool_automation_rules(action="list", name="", topic_filter="", condition_val="", action_type="mqtt_pub", action_target="", action_payload="", rule_id=0):
    with DB_LOCK:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        if action == "list":
            c.execute("SELECT id, name, topic_filter, condition_val, action_type, action_target, action_payload, enabled, triggered_count, last_triggered FROM rules ORDER BY id ASC")
            rows = [
                {"id": r[0], "name": r[1], "topic_filter": r[2], "condition_val": r[3],
                 "action_type": r[4], "action_target": r[5], "action_payload": r[6],
                 "enabled": bool(r[7]), "triggered_count": r[8], "last_triggered": r[9]}
                for r in c.fetchall()
            ]
            conn.close()
            return {"rules": rows, "recent_mqtt": list(RECENT_MQTT)[:15]}
        elif action == "add":
            c.execute("""
                INSERT INTO rules (name, topic_filter, condition_val, action_type, action_target, action_payload, enabled)
                VALUES (?, ?, ?, ?, ?, ?, 1)
            """, (name or "Custom Rule", topic_filter, condition_val, action_type, action_target, action_payload))
            conn.commit()
            rid = c.lastrowid
            conn.close()
            return {"status": "created", "id": rid}
        elif action == "delete" and rule_id:
            c.execute("DELETE FROM rules WHERE id = ?", (int(rule_id),))
            conn.commit()
            conn.close()
            return {"status": "deleted", "id": rule_id}
        conn.close()
        return {"error": "Unsupported action"}


def tool_network_diagnostics(target="discord.com", mode="dns"):
    clean = re.sub(r"[^a-zA-Z0-9.:-]", "", target)
    if mode == "dns":
        return {"mode": "dns", "target": clean, "result": sh(f"dig @127.0.0.1 {clean} +short +stats | head -n 10", timeout=6)}
    elif mode == "ping":
        return {"mode": "ping", "target": clean, "result": sh(f"ping -c 3 -W 2 {clean}", timeout=8)}
    elif mode == "arp":
        return {"mode": "arp", "result": sh("ip neigh show", timeout=5)}
    elif mode == "gateway":
        return {"mode": "gateway", "result": sh("systemctl status zapret-gateway auto-dpi --no-pager | head -n 22", timeout=5)}
    return {"error": "Invalid mode"}


def tool_remote_access_status():
    ts_svc = sh("systemctl is-active tailscaled 2>/dev/null")
    cf_svc = sh("systemctl is-active cloudflared 2>/dev/null")
    ts_ip = sh("tailscale ip -4 2>/dev/null | head -n 1")
    ts_peers = []
    try:
        raw = sh("tailscale status --json 2>/dev/null", timeout=5)
        if raw.startswith("{"):
            data = json.loads(raw)
            for p in (data.get("Peer") or {}).values():
                ts_peers.append({
                    "name": p.get("HostName", "?"),
                    "ip": (p.get("TailscaleIPs") or ["?"])[0],
                    "online": bool(p.get("Online")),
                    "os": p.get("OS", "?")
                })
    except Exception:
        pass
    cf_conns = "unknown"
    try:
        with urllib.request.urlopen("http://127.0.0.1:20241/metrics", timeout=2) as r:
            m = re.search(r"cloudflared_tunnel_ha_connections\s+(\d+)", r.read().decode("utf-8", errors="ignore"))
            if m:
                cf_conns = f"{m.group(1)} HA QUIC"
    except Exception:
        pass
    return {
        "tailscale": {"service": ts_svc, "ip": ts_ip or "?", "exit_node": True, "peers": ts_peers},
        "cloudflared": {"service": cf_svc, "connections": cf_conns, "url": get_settings().get("cf_tunnel_url") or "Not set"}
    }


def tool_service_logs(service="pi-agent", lines=25):
    allowed = set(CORE_SERVICES)
    if service not in allowed:
        return {"error": f"Service must be one of: {', '.join(sorted(allowed))}"}
    n = max(5, min(int(lines), 60))
    return {"service": service, "status": sh(f"systemctl is-active {service} 2>/dev/null"), "logs": sh(f"journalctl -u {service} -n {n} --no-pager", timeout=6)}


def tool_service_restart(service: str):
    if service not in set(CORE_SERVICES):
        return {"status": "error", "message": f"Service not allowed: {service}"}
    if service == "pi-agent":
        threading.Timer(1.0, lambda: sh("systemctl restart pi-agent")).start()
        return {"status": "restarting", "service": service}
    sh(f"systemctl restart {service}", timeout=12)
    return {"status": sh(f"systemctl is-active {service} 2>/dev/null") or "unknown", "service": service}


def tool_autodpi_exemptions(action="list", ip="", exempt=True):
    exempt_set = set()
    if os.path.exists(EXEMPT_LIST_PATH):
        for line in open(EXEMPT_LIST_PATH, "r", encoding="utf-8"):
            v = line.strip()
            if re.match(r"^\d+\.\d+\.\d+\.\d+$", v):
                exempt_set.add(v)
    if os.path.exists(DNS_FW_SCRIPT):
        txt = open(DNS_FW_SCRIPT, "r", encoding="utf-8").read()
        for m in re.findall(r"iptables -t nat -A AUTODPI_DNS -s (\d+\.\d+\.\d+\.\d+) -j RETURN", txt):
            exempt_set.add(m)
    if action == "set" and re.match(r"^\d+\.\d+\.\d+\.\d+$", ip or ""):
        if exempt:
            exempt_set.add(ip)
        else:
            exempt_set.discard(ip)
        with open(EXEMPT_LIST_PATH, "w", encoding="utf-8") as f:
            f.write("\n".join(sorted(exempt_set)) + ("\n" if exempt_set else ""))
        if os.path.exists(DNS_FW_SCRIPT):
            sh(f"sh {DNS_FW_SCRIPT}", timeout=8)
    return {"exempt_ips": sorted(exempt_set)}


def _ping_ms(cmd: str):
    out = sh(cmd, timeout=4)
    m = re.search(r"time=([0-9.]+)\s*ms", out)
    return float(m.group(1)) if m else -1.0


def sample_metrics_once():
    try:
        temp_s = sh("vcgencmd measure_temp 2>/dev/null || cat /sys/class/thermal/thermal_zone0/temp")
        m = re.search(r"([0-9.]+)", temp_s)
        cpu_temp = float(m.group(1)) if m else 0.0
        if cpu_temp > 200:
            cpu_temp = round(cpu_temp / 1000.0, 1)
        mem_raw = sh("free -m")
        ram_pct = 0.0
        for line in mem_raw.splitlines():
            if line.startswith("Mem:"):
                p = line.split()
                ram_pct = round((int(p[2]) / max(1, int(p[1]))) * 100.0, 1)
        p4 = _ping_ms("ping -4 -c 1 -W 2 1.1.1.1")
        p6 = _ping_ms("ping -6 -c 1 -W 2 2606:4700:4700::1111")
        ts = int(time.time())
        with DB_LOCK:
            conn = sqlite3.connect(DB_PATH)
            conn.execute("INSERT OR REPLACE INTO metrics_history (ts, cpu_temp, ram_pct, ping4_ms, ping6_ms) VALUES (?, ?, ?, ?, ?)",
                         (ts, cpu_temp, ram_pct, p4, p6))
            conn.execute("DELETE FROM metrics_history WHERE ts < ?", (ts - 86400,))
            conn.commit()
            conn.close()
    except Exception:
        pass


def tool_get_metrics():
    with DB_LOCK:
        conn = sqlite3.connect(DB_PATH)
        rows = conn.execute("SELECT ts, cpu_temp, ram_pct, ping4_ms, ping6_ms FROM metrics_history ORDER BY ts ASC LIMIT 288").fetchall()
        conn.close()
    return {"points": [{"ts": r[0], "cpu_temp": r[1], "ram_pct": r[2], "ping4_ms": r[3], "ping6_ms": r[4]} for r in rows]}


def sync_cloudflare_ddns(force=False):
    cfg = get_settings()
    if not force and cfg.get("cf_ddns_enabled", "0") != "1":
        return {"status": "disabled"}
    token = cfg.get("cf_api_token", "").strip()
    zone_id = cfg.get("cf_zone_id", "").strip()
    rec_name = cfg.get("cf_record_name", "").strip()
    if not (token and zone_id and rec_name):
        return {"status": "error", "message": "Missing Cloudflare Token, Zone ID, or Record Name"}
    ipv6 = sh(f"ip -6 -o addr show dev {_detect_lan_iface()} scope global | awk '{{print $4}}' | cut -d/ -f1 | head -n 1")
    if not ipv6 or ":" not in ipv6:
        update_settings({"cf_last_status": "No global IPv6 on eth0"})
        return {"status": "error", "message": "No global IPv6 on eth0"}
    if not force and ipv6 == cfg.get("cf_last_ipv6", ""):
        return {"status": "unchanged", "ipv6": ipv6}
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    try:
        q_url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records?type=AAAA&name={urllib.parse.quote(rec_name)}"
        req = urllib.request.Request(q_url, headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=12) as r:
            res = json.loads(r.read().decode("utf-8"))
        records = res.get("result") or []
        body = json.dumps({"type": "AAAA", "name": rec_name, "content": ipv6, "ttl": 120, "proxied": False}).encode("utf-8")
        if records:
            rid = records[0]["id"]
            u_url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{rid}"
            req2 = urllib.request.Request(u_url, data=body, headers=headers, method="PUT")
        else:
            u_url = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records"
            req2 = urllib.request.Request(u_url, data=body, headers=headers, method="POST")
        with urllib.request.urlopen(req2, timeout=12) as r2:
            res2 = json.loads(r2.read().decode("utf-8"))
        if res2.get("success"):
            st = f"Updated {ipv6} @ {time.strftime('%H:%M')}"
            update_settings({"cf_last_ipv6": ipv6, "cf_last_status": st})
            return {"status": "updated", "ipv6": ipv6, "record": rec_name}
        err = str(res2.get("errors"))[:100]
        update_settings({"cf_last_status": f"Error: {err}"})
        return {"status": "error", "message": err}
    except Exception as e:
        update_settings({"cf_last_status": f"Error: {str(e)[:80]}"})
        return {"status": "error", "message": str(e)}


def _send_telegram_alert(text: str):
    cfg = get_settings()
    token = cfg.get("telegram_bot_token", "").strip()
    chat_id = cfg.get("telegram_chat_id", "").strip()
    if not (token and chat_id):
        return
    try:
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        body = json.dumps({"chat_id": chat_id, "text": text}).encode("utf-8")
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
        urllib.request.urlopen(req, timeout=10)
    except Exception:
        pass


def check_service_watchdog():
    for svc in CORE_SERVICES:
        st = sh(f"systemctl is-active {svc} 2>/dev/null") or "inactive"
        prev = LAST_SVC_STATE.get(svc)
        LAST_SVC_STATE[svc] = st
        if prev == "active" and st != "active":
            _send_telegram_alert(f"⚠️ Pi-NetSafe Watchdog: service `{svc}` transitioned from active -> {st}!")
        elif prev and prev != "active" and st == "active":
            _send_telegram_alert(f"✅ Pi-NetSafe Watchdog: service `{svc}` recovered (active).")


def background_monitors():
    time.sleep(2)
    sample_metrics_once()
    check_service_watchdog()
    ticks = 0
    while True:
        time.sleep(60)
        ticks += 1
        try:
            check_service_watchdog()
        except Exception:
            pass
        if ticks % 5 == 0:
            try:
                sample_metrics_once()
                sync_cloudflare_ddns(force=False)
            except Exception:
                pass


# =====================================================================
# OpenAI / Gemini Compatible Tool Schemas
# =====================================================================
TOOLS_SCHEMA = [
    {
        "type": "function",
        "function": {
            "name": "get_system_telemetry",
            "description": "Read live Raspberry Pi Zero telemetry: CPU temp, clock, RAM/ZRAM, SD disk, IPv6 address, and Zapret status.",
            "parameters": {"type": "object", "properties": {}}
        }
    },
    {
        "type": "function",
        "function": {
            "name": "health_audit",
            "description": "Run a full health audit across all 9 core services, IPv6 connectivity, eth0 link speed, and RAM pressure.",
            "parameters": {"type": "object", "properties": {}}
        }
    },
    {
        "type": "function",
        "function": {
            "name": "lan_devices",
            "description": "List all pinned static DHCP devices and active LAN neighbors with Online/Offline status, IP, MAC, and WoL capability.",
            "parameters": {"type": "object", "properties": {}}
        }
    },
    {
        "type": "function",
        "function": {
            "name": "wake_on_lan",
            "description": "Send a Wake-on-LAN Magic Packet to a LAN PC by device name (e.g., MY-PC, MSI, Laptop-Lenovo, Workstation-PC) or MAC address.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Device name or MAC address (defaults to MY-PC RTL8153 00:11:22:33:44:55)"}
                }
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "auto_dpi",
            "description": "Inspect, modify, or live-probe the Dynamic Auto-DPI blocked domains list (/opt/auto-dpi/blocked_domains.json).",
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["status", "add", "remove", "probe"]},
                    "domain": {"type": "string", "description": "Domain to add, remove, or probe"}
                },
                "required": ["action"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "pihole_analytics",
            "description": "Get Pi-hole Top 10 Blocked Domains and Top 10 Clients over the last N hours.",
            "parameters": {
                "type": "object",
                "properties": {"hours": {"type": "integer", "description": "Lookback window in hours (default 24)"}}
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "pihole_control",
            "description": "Check Pi-hole v6 + Unbound DNSSEC status, or block/unblock a domain.",
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["status", "block", "unblock"]},
                    "domain": {"type": "string"}
                },
                "required": ["action"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "mqtt_publish",
            "description": "Publish a message to the local Mosquitto MQTT broker.",
            "parameters": {
                "type": "object",
                "properties": {"topic": {"type": "string"}, "payload": {"type": "string"}},
                "required": ["topic", "payload"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "automation_rules",
            "description": "List, add, or delete MQTT automation rules.",
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["list", "add", "delete"]},
                    "name": {"type": "string"},
                    "topic_filter": {"type": "string"},
                    "condition_val": {"type": "string"},
                    "action_type": {"type": "string", "enum": ["mqtt_pub", "wol", "shell"]},
                    "action_target": {"type": "string"},
                    "action_payload": {"type": "string"},
                    "rule_id": {"type": "integer"}
                },
                "required": ["action"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "remote_access_status",
            "description": "Check Tailscale Subnet Router / Exit Node peers and Cloudflare Tunnel status.",
            "parameters": {"type": "object", "properties": {}}
        }
    },
    {
        "type": "function",
        "function": {
            "name": "network_diagnostics",
            "description": "Run DNS (dig), ping, ARP table, or Zapret/Auto-DPI gateway diagnostics.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "mode": {"type": "string", "enum": ["dns", "ping", "arp", "gateway"]}
                },
                "required": ["mode"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "service_logs",
            "description": "Read recent systemd journalctl logs for any of the 9 core services.",
            "parameters": {
                "type": "object",
                "properties": {
                    "service": {"type": "string", "enum": CORE_SERVICES},
                    "lines": {"type": "integer"}
                },
                "required": ["service"]
            }
        }
    }
]


def execute_tool(name: str, args: dict):
    if name == "get_system_telemetry":
        return tool_get_system_telemetry()
    elif name == "health_audit":
        return tool_health_audit()
    elif name == "lan_devices":
        return tool_lan_devices()
    elif name == "wake_on_lan":
        return send_wol_packet(args.get("target") or args.get("mac_address") or "")
    elif name == "auto_dpi":
        return tool_auto_dpi(args.get("action", "status"), args.get("domain", ""))
    elif name == "pihole_analytics":
        return tool_pihole_analytics(args.get("hours", 24))
    elif name == "pihole_control":
        return tool_pihole_control(args.get("action", "status"), args.get("domain", ""))
    elif name == "mqtt_publish":
        return tool_mqtt_publish(args.get("topic", "home/test"), args.get("payload", "1"))
    elif name == "automation_rules":
        return tool_automation_rules(**args)
    elif name == "remote_access_status":
        return tool_remote_access_status()
    elif name == "network_diagnostics":
        return tool_network_diagnostics(args.get("target", "discord.com"), args.get("mode", "dns"))
    elif name == "service_logs":
        return tool_service_logs(args.get("service", "pi-agent"), args.get("lines", 15))
    return {"error": f"Unknown tool: {name}"}


# =====================================================================
# AI Agent Loop (Gemini / OpenAI / Groq / Ollama + Edge Tool Router)
# =====================================================================
SYSTEM_PROMPT = (
    "You are Pi-Zero Sentinel v2, an expert AI home-network & infrastructure assistant running on a Raspberry Pi Zero (192.168.1.9) behind Turkcell Superonline fiber (IPv4 CGNAT + native public IPv6). "
    "You have live tools for: 9-service health audit, hardware telemetry, Pi-hole v6 + Unbound DNSSEC & 24h Top Blocked/Clients analytics, Dynamic Auto-DPI (blocked_domains.json), "
    "LAN device registry & multi-device Wake-on-LAN (MY-PC RTL8153 00:11:22:33:44:55, Laptop-Lenovo, Workstation-PC, MSI), Tailscale Subnet Router & Exit Node, Cloudflare Tunnel (sentinel.example.com), MQTT rules, and service logs. "
    "Always call tools for live facts rather than guessing. Be concise, technical, and format responses cleanly with Markdown."
)


def call_openai_compatible_llm(url, api_key, model, messages):
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    payload = {
        "model": model,
        "messages": messages,
        "tools": TOOLS_SCHEMA,
        "tool_choice": "auto",
        "temperature": 0.2
    }
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=35) as resp:
        return json.loads(resp.read().decode("utf-8"))


def local_intent_agent(user_msg: str):
    low = user_msg.lower()
    tools_used = []
    parts = []

    if any(k in low for k in ["wake", "wol", "turn on"]):
        target = ""
        for name in ("msi", "lenovo", "workstation", "laptop", "g14"):
            if name in low:
                target = name
                break
        res = send_wol_packet(target)
        tools_used.append("wake_on_lan")
        parts.append(f"**Wake-on-LAN Sent:** `{', '.join(res.get('sent_to', []))}` via `{res.get('broadcast', '')}` (`{res.get('status')}`).")

    if any(k in low for k in ["device", "lan", "dhcp", "pinned", "online"]):
        d = tool_lan_devices()
        tools_used.append("lan_devices")
        lines = [f"- **{x['name']}** (`{x['ip']}`, `{x['mac']}`) — {'Online' if x['online'] else 'Offline'}" for x in d["devices"][:12]]
        parts.append(f"**LAN Devices ({d['count']} total, {d['pinned_count']} pinned):**\n" + "\n".join(lines))

    if any(k in low for k in ["autodpi", "auto-dpi", "dpi", "blocked domain"]):
        ad = tool_auto_dpi("status")
        tools_used.append("auto_dpi")
        parts.append(f"**Auto-DPI (`{ad['service']}`):** `{ad['count']}` domains bypassed:\n" + ", ".join(f"`{x}`" for x in ad["domains"][:20]))

    if any(k in low for k in ["top blocked", "top client", "analytics", "stats"]):
        an = tool_pihole_analytics(24)
        tools_used.append("pihole_analytics")
        tb = "\n".join(f"- `{x['domain']}` ({x['count']})" for x in an["top_blocked"][:5])
        tc = "\n".join(f"- **{x['name']}** ({x['count']} queries, {x['blocked']} blocked)" for x in an["top_clients"][:5])
        parts.append(f"**Pi-hole 24h Analytics (`{an['total_queries']}` queries, `{an['block_pct']}%` blocked):**\n**Top Blocked:**\n{tb}\n**Top Clients:**\n{tc}")

    if any(k in low for k in ["audit", "health", "service", "ipv6"]):
        h = tool_health_audit()
        tools_used.append("health_audit")
        anom = "\n".join(f"- {a}" for a in h["anomalies"]) if h["anomalies"] else "- None — all systems nominal!"
        parts.append(f"**System Health Audit (`{h['status']}` — {h['healthy_count']}/{h['total_services']} services active):**\n- **IPv6:** `{h['ipv6_global']}`\n- **Anomalies:**\n{anom}")

    if not parts:
        tel = tool_get_system_telemetry()
        tools_used.append("get_system_telemetry")
        mem = tel.get("memory", {})
        parts.append(
            f"**Pi-Zero Sentinel v2 (`{tel['hostname']}`):**\n"
            f"- **CPU:** `{tel['arm_clock']}` | Temp: `{tel['cpu_temp']}` | RAM: `{mem.get('used_mb','?')}/{mem.get('total_mb','?')} MB`\n"
            f"- **IPv6:** `{tel['ipv6_global']}` | Uptime: `{tel['uptime']}`\n\n"
            f"*(Add your Gemini API key in **Settings** for full interactive AI reasoning, or try: `health audit`, `lan devices`, `wake msi`, `autodpi`, `top blocked`!)*"
        )

    return "\n\n".join(parts), tools_used


def run_agent_chat(user_message: str):
    cfg = get_settings()
    provider = cfg.get("llm_provider", "gemini")
    api_key = cfg.get("llm_api_key", "").strip()
    tools_called = []

    messages = [{"role": "system", "content": SYSTEM_PROMPT}]
    try:
        conn = sqlite3.connect(DB_PATH)
        rows = conn.execute("SELECT role, content FROM chat_history ORDER BY id DESC LIMIT 8").fetchall()
        conn.close()
        for r_role, r_content in reversed(rows):
            if r_role in ("user", "assistant") and r_content:
                messages.append({"role": r_role, "content": r_content[:1500]})
    except Exception:
        pass
    messages.append({"role": "user", "content": user_message})

    url = ""
    model = ""
    if provider == "ollama":
        url = cfg.get("ollama_url", "http://192.168.1.7:11434/v1/chat/completions")
        model = cfg.get("ollama_model", "qwen2.5:7b")
    elif api_key:
        url = cfg.get("llm_base_url", "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions")
        model = cfg.get("llm_model", "gemini-2.5-flash")

    if url and (api_key or provider == "ollama"):
        try:
            for _ in range(5):
                resp = call_openai_compatible_llm(url, api_key, model, messages)
                choice = resp["choices"][0]["message"]
                messages.append(choice)
                tcalls = choice.get("tool_calls") or []
                if not tcalls:
                    reply = choice.get("content") or "Done."
                    save_chat(user_message, reply, tools_called)
                    return {"reply": reply, "tools_used": tools_called, "mode": f"{provider}:{model}"}
                for tc in tcalls:
                    fn_name = tc["function"]["name"]
                    try:
                        fn_args = json.loads(tc["function"].get("arguments") or "{}")
                    except Exception:
                        fn_args = {}
                    tools_called.append(fn_name)
                    tool_res = execute_tool(fn_name, fn_args)
                    messages.append({
                        "role": "tool",
                        "tool_call_id": tc["id"],
                        "name": fn_name,
                        "content": json.dumps(tool_res)
                    })
        except Exception as e:
            fallback_reply, local_tools = local_intent_agent(user_message)
            tools_called.extend(local_tools)
            reply = f"{fallback_reply}\n\n> *Note: External LLM (`{provider}`) returned `{e}`; answered via built-in Edge Tool Router.*"
            save_chat(user_message, reply, tools_called)
            return {"reply": reply, "tools_used": tools_called, "mode": "edge-fallback"}

    reply, tools_called = local_intent_agent(user_message)
    save_chat(user_message, reply, tools_called)
    return {"reply": reply, "tools_used": tools_called, "mode": "built-in-edge-agent"}


def save_chat(user_msg: str, assistant_msg: str, tools_used: list):
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    with DB_LOCK:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("INSERT INTO chat_history (ts, role, content, tools_used) VALUES (?, ?, ?, ?)", (ts, "user", user_msg, ""))
        c.execute("INSERT INTO chat_history (ts, role, content, tools_used) VALUES (?, ?, ?, ?)", (ts, "assistant", assistant_msg, ",".join(tools_used)))
        c.execute("DELETE FROM chat_history WHERE id NOT IN (SELECT id FROM chat_history ORDER BY id DESC LIMIT 40)")
        conn.commit()
        conn.close()


def telegram_poller():
    offset = 0
    while True:
        try:
            cfg = get_settings()
            token = cfg.get("telegram_bot_token", "").strip()
            allowed_chat = cfg.get("telegram_chat_id", "").strip()
            if not token:
                time.sleep(10)
                continue
            url = f"https://api.telegram.org/bot{token}/getUpdates?timeout=20&offset={offset}"
            with urllib.request.urlopen(url, timeout=25) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            for upd in data.get("result", []):
                offset = upd["update_id"] + 1
                msg = upd.get("message") or {}
                chat_id = str(msg.get("chat", {}).get("id", ""))
                text = msg.get("text", "")
                if not text or (allowed_chat and chat_id != allowed_chat):
                    continue
                res = run_agent_chat(text)
                send_url = f"https://api.telegram.org/bot{token}/sendMessage"
                body = json.dumps({"chat_id": chat_id, "text": res["reply"]}).encode("utf-8")
                req = urllib.request.Request(send_url, data=body, headers={"Content-Type": "application/json"}, method="POST")
                urllib.request.urlopen(req, timeout=10)
        except Exception:
            time.sleep(5)


# =====================================================================
# State-of-the-Art Sentinel v2 Dark Glassmorphic Web UI
# =====================================================================
INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Pi-NetSafe Sentinel v2.3</title>
<style>
:root{
  --bg:#070b14;--bg2:#0e1525;--card:rgba(15,23,42,.82);--border:rgba(148,163,184,.15);
  --text:#e2e8f0;--muted:#94a3b8;--accent:#38bdf8;--accent2:#818cf8;--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444;
}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:Inter,system-ui,-apple-system,sans-serif;background:radial-gradient(circle at 15% 0%,#12203d 0%,var(--bg) 55%);color:var(--text);min-height:100vh;padding:14px}
.wrap{max-width:1380px;margin:0 auto;display:flex;flex-direction:column;gap:14px}
header{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;background:var(--card);border:1px solid var(--border);border-radius:14px;padding:12px 18px;backdrop-filter:blur(12px)}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:1.1rem;letter-spacing:-.02em}
.brand .dot{width:10px;height:10px;border-radius:50%;background:var(--ok);box-shadow:0 0 10px var(--ok)}
.pills{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.pill{font-size:.76rem;padding:4px 10px;border-radius:999px;background:rgba(56,189,248,.12);border:1px solid rgba(56,189,248,.28);color:var(--accent)}
.pill.ok{background:rgba(34,197,94,.12);border-color:rgba(34,197,94,.3);color:var(--ok)}
.pill.warn{background:rgba(245,158,11,.12);border-color:rgba(245,158,11,.3);color:var(--warn)}
.btn{background:linear-gradient(135deg,var(--accent),var(--accent2));color:#04101f;border:none;border-radius:9px;padding:7px 13px;font-weight:600;font-size:.82rem;cursor:pointer;transition:.15s}
.btn:hover{opacity:.9;transform:translateY(-1px)}
.btn.sec{background:rgba(148,163,184,.14);color:var(--text);border:1px solid var(--border)}
.btn.sm{padding:4px 9px;font-size:.75rem;border-radius:7px}
.grid{display:grid;grid-template-columns:1.05fr 1.15fr;gap:14px}
@media(max-width:960px){.grid{grid-template-columns:1fr}}
.card{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:14px;backdrop-filter:blur(12px);display:flex;flex-direction:column;gap:10px}
.chat-box{height:520px;overflow-y:auto;display:flex;flex-direction:column;gap:10px;padding-right:4px}
.msg{max-width:92%;padding:10px 13px;border-radius:12px;font-size:.88rem;line-height:1.48;white-space:pre-wrap;word-break:break-word}
.msg.user{align-self:flex-end;background:linear-gradient(135deg,#0284c7,#4f46e5);color:#fff}
.msg.bot{align-self:flex-start;background:rgba(30,41,59,.88);border:1px solid var(--border)}
.msg .tools{display:flex;flex-wrap:wrap;gap:5px;margin-top:6px}
.msg .tbadge{font-size:.68rem;padding:2px 7px;border-radius:6px;background:rgba(56,189,248,.15);color:var(--accent)}
.chips{display:flex;flex-wrap:wrap;gap:6px}
.chip{font-size:.74rem;padding:4px 10px;border-radius:999px;background:rgba(148,163,184,.1);border:1px solid var(--border);color:var(--muted);cursor:pointer}
.chip:hover{color:var(--text);border-color:var(--accent)}
.chat-in{display:flex;gap:8px}
input,select{background:var(--bg2);color:var(--text);border:1px solid var(--border);border-radius:9px;padding:8px 11px;font-size:.86rem;outline:none;width:100%}
input:focus{border-color:var(--accent)}
.tabs{display:flex;gap:6px;border-bottom:1px solid var(--border);padding-bottom:8px;flex-wrap:wrap}
.tab{background:transparent;border:1px solid transparent;color:var(--muted);padding:6px 12px;border-radius:8px;cursor:pointer;font-size:.82rem;font-weight:600}
.tab.active{background:rgba(56,189,248,.14);border-color:rgba(56,189,248,.3);color:var(--accent)}
.pane{display:none;flex-direction:column;gap:10px}
.pane.active{display:flex}
.kpis{display:grid;grid-template-columns:repeat(3,1fr);gap:8px}
.kpi{background:rgba(15,23,42,.7);border:1px solid var(--border);border-radius:10px;padding:10px}
.kpi .lbl{font-size:.72rem;color:var(--muted)}
.kpi .val{font-size:1.02rem;font-weight:700;margin-top:2px}
.svc-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:6px}
.svc{display:flex;align-items:center;justify-content:space-between;background:rgba(15,23,42,.6);border:1px solid var(--border);border-radius:8px;padding:6px 9px;font-size:.76rem;cursor:pointer;transition:.15s}
.svc:hover{border-color:var(--accent);background:rgba(56,189,248,.1)}
.sparks{display:grid;grid-template-columns:repeat(3,1fr);gap:8px}
.spark{background:rgba(15,23,42,.65);border:1px solid var(--border);border-radius:10px;padding:8px}
.spark .lbl{font-size:.7rem;color:var(--muted);display:flex;justify-content:space-between;margin-bottom:4px}
.spark svg{width:100%;height:38px;display:block}
pre.logbox{background:#050810;border:1px solid var(--border);border-radius:9px;padding:10px;font-size:.73rem;max-height:300px;overflow:auto;color:#cbd5e1;white-space:pre-wrap;word-break:break-all}
.sdot{width:8px;height:8px;border-radius:50%;display:inline-block}
.sdot.on{background:var(--ok)}.sdot.off{background:var(--bad)}
table{width:100%;border-collapse:collapse;font-size:.8rem}
th,td{text-align:left;padding:7px 6px;border-bottom:1px solid var(--border)}
th{color:var(--muted);font-weight:600;font-size:.73rem;text-transform:uppercase}
.domain-tags{display:flex;flex-wrap:wrap;gap:6px;max-height:180px;overflow-y:auto}
.dtag{display:inline-flex;align-items:center;gap:6px;background:rgba(129,140,248,.14);border:1px solid rgba(129,140,248,.3);border-radius:8px;padding:3px 8px;font-size:.76rem}
.dtag button{background:none;border:none;color:var(--bad);cursor:pointer;font-weight:700}
.modal-bg{position:fixed;inset:0;background:rgba(0,0,0,.7);display:none;align-items:center;justify-content:center;z-index:50}
.modal-bg.open{display:flex}
.modal{background:var(--bg2);border:1px solid var(--border);border-radius:14px;padding:18px;width:92%;max-width:460px;display:flex;flex-direction:column;gap:10px}
.row{display:flex;gap:8px;align-items:center}
code{background:rgba(15,23,42,.9);padding:1px 5px;border-radius:5px;font-family:ui-monospace,monospace;font-size:.82em;color:#7dd3fc}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand"><span class="dot" id="hdr-dot"></span> Pi-NetSafe Sentinel <span class="pill">v2.3</span></div>
    <div class="pills">
      <span class="pill ok" id="p-svcs">Services: ...</span>
      <span class="pill" id="p-ipv6">IPv6: ...</span>
      <span class="pill" id="p-llm">AI: Edge</span>
      <button class="btn sec sm" onclick="openSettings()">Gemini / Settings</button>
    </div>
  </header>

  <div class="grid">
    <!-- Left: Interactive AI Chatbot -->
    <div class="card">
      <div class="row" style="justify-content:space-between">
        <strong>Sentinel AI Assistant</strong>
        <span style="font-size:.74rem;color:var(--muted)" id="chat-mode">Ready</span>
      </div>
      <div class="chat-box" id="chat-box"></div>
      <div class="chips">
        <span class="chip" onclick="ask('Run a full health audit')">Health Audit</span>
        <span class="chip" onclick="ask('Show all LAN devices and online status')">LAN Devices</span>
        <span class="chip" onclick="ask('Wake MY-PC')">Wake MY-PC</span>
        <span class="chip" onclick="ask('Show Pi-hole 24h top blocked and top clients')">Top Blocked</span>
        <span class="chip" onclick="ask('List Auto-DPI bypassed domains')">Auto-DPI List</span>
      </div>
      <div class="chat-in">
        <input id="chat-input" placeholder="Ask Sentinel anything (e.g. 'wake MSI', 'health audit', 'block ads.example.com')..." onkeydown="if(event.key==='Enter')sendChat()">
        <button class="btn" onclick="sendChat()">Send</button>
      </div>
    </div>

    <!-- Right: Tabbed Control Panels -->
    <div class="card">
      <div class="tabs">
        <button class="tab active" onclick="switchTab('overview',this)">Overview & Health</button>
        <button class="tab" onclick="switchTab('devices',this)">LAN Devices & WoL</button>
        <button class="tab" onclick="switchTab('autodpi',this)">Auto-DPI & Analytics</button>
        <button class="tab" onclick="switchTab('mqtt',this)">MQTT & Rules</button>
      </div>

      <!-- Tab 1: Overview -->
      <div class="pane active" id="pane-overview">
        <div class="kpis">
          <div class="kpi"><div class="lbl">CPU / Temp</div><div class="val" id="k-cpu">...</div></div>
          <div class="kpi"><div class="lbl">RAM / ZRAM</div><div class="val" id="k-ram">...</div></div>
          <div class="kpi"><div class="lbl">Pi-hole Today</div><div class="val" id="k-pi">...</div></div>
        </div>
        <div style="font-size:.78rem;color:var(--muted);font-weight:600">11-Service Health Matrix <span style="font-weight:400">(click any service for logs / restart)</span></div>
        <div class="svc-grid" id="svc-grid"></div>
        <div class="sparks">
          <div class="spark"><div class="lbl"><span>CPU Temp</span><b id="sp-temp-v">--</b></div><svg id="sp-temp" viewBox="0 0 120 38" preserveAspectRatio="none"></svg></div>
          <div class="spark"><div class="lbl"><span>RAM Used</span><b id="sp-ram-v">--</b></div><svg id="sp-ram" viewBox="0 0 120 38" preserveAspectRatio="none"></svg></div>
          <div class="spark"><div class="lbl"><span>CF Ping v4/v6</span><b id="sp-ping-v">--</b></div><svg id="sp-ping" viewBox="0 0 120 38" preserveAspectRatio="none"></svg></div>
        </div>
        <div id="anomalies-box" style="font-size:.78rem;color:var(--warn)"></div>
        <div class="row" style="justify-content:space-between;margin-top:2px;flex-wrap:wrap">
          <span style="font-size:.76rem;color:var(--muted)" id="remote-summary">Tailscale & Cloudflare: loading...</span>
          <div class="row">
            <button class="btn sec sm" onclick="syncDdns()">Sync DDNS</button>
            <button class="btn sec sm" onclick="refreshAll()">Refresh</button>
          </div>
        </div>
      </div>

      <!-- Tab 2: LAN Devices & WoL -->
      <div class="pane" id="pane-devices">
        <div style="max-height:460px;overflow-y:auto">
          <table>
            <thead><tr><th>Device</th><th>IP</th><th>Status</th><th>Auto-DPI</th><th>WoL</th></tr></thead>
            <tbody id="dev-tbody"></tbody>
          </table>
        </div>
      </div>

      <!-- Tab 3: Auto-DPI & Analytics -->
      <div class="pane" id="pane-autodpi">
        <div class="row">
          <input id="dpi-probe" placeholder="Live DPI probe (e.g. discord.com)">
          <button class="btn sec sm" onclick="probeDpi()">Probe</button>
        </div>
        <div id="dpi-probe-res" style="font-size:.76rem;color:var(--muted)"></div>
        <div class="row">
          <input id="dpi-add" placeholder="Add domain to Auto-DPI (e.g. example.com)">
          <button class="btn sm" onclick="addDpi()">Add</button>
        </div>
        <div class="domain-tags" id="dpi-tags"></div>
        <div style="font-size:.78rem;color:var(--muted);font-weight:600;margin-top:6px">Pi-hole 24h Top Blocked Domains</div>
        <div id="top-blocked" style="font-size:.78rem"></div>
        <div style="font-size:.78rem;color:var(--muted);font-weight:600;margin-top:4px">Pi-hole 24h Top Clients</div>
        <div id="top-clients" style="font-size:.78rem"></div>
      </div>

      <!-- Tab 4: MQTT & Rules -->
      <div class="pane" id="pane-mqtt">
        <div class="row">
          <input id="m-topic" placeholder="Topic (e.g. home/pc/wake)">
          <input id="m-payload" placeholder="Payload (e.g. 1)" style="max-width:120px">
          <button class="btn sm" onclick="pubMqtt()">Publish</button>
        </div>
        <div style="font-size:.78rem;color:var(--muted);font-weight:600">Add Automation Rule</div>
        <div class="row" style="flex-wrap:wrap">
          <input id="r-name" placeholder="Rule Name" style="flex:1;min-width:110px">
          <input id="r-topic" placeholder="Topic (home/pc/wake)" style="flex:1;min-width:120px">
          <input id="r-cond" placeholder="Payload match" style="max-width:100px">
        </div>
        <div class="row" style="flex-wrap:wrap">
          <select id="r-type" style="max-width:120px">
            <option value="wol">Wake-on-LAN</option>
            <option value="mqtt_pub">MQTT Publish</option>
            <option value="shell">Shell Cmd</option>
          </select>
          <input id="r-target" placeholder="Target (MAC / topic / cmd)" style="flex:1;min-width:140px">
          <input id="r-payload" placeholder="Action payload" style="max-width:120px">
          <button class="btn sm" onclick="addRule()">Add</button>
        </div>
        <div style="font-size:.78rem;color:var(--muted);font-weight:600">Active Automation Rules</div>
        <div id="rules-list" style="font-size:.78rem;display:flex;flex-direction:column;gap:6px"></div>
        <div style="font-size:.78rem;color:var(--muted);font-weight:600">Recent MQTT Events</div>
        <div id="mqtt-log" style="font-size:.75rem;max-height:130px;overflow-y:auto;color:var(--muted)"></div>
      </div>
    </div>
  </div>
</div>

<!-- Settings Modal -->
<div class="modal-bg" id="settings-modal">
  <div class="modal" style="max-height:90vh;overflow-y:auto">
    <strong>Pi-NetSafe Sentinel Settings</strong>
    <label style="font-size:.76rem;color:var(--muted)">LLM Provider</label>
    <select id="s-provider">
      <option value="gemini">Google Gemini (Recommended)</option>
      <option value="openai">OpenAI / Compatible</option>
      <option value="ollama">Local Ollama</option>
    </select>
    <label style="font-size:.76rem;color:var(--muted)">Model</label>
    <input id="s-model" placeholder="gemini-2.5-flash">
    <label style="font-size:.76rem;color:var(--muted)">Gemini / LLM API Key</label>
    <input id="s-key" type="password" placeholder="AIzaSy...">
    <label style="font-size:.76rem;color:var(--muted)">API Base URL</label>
    <input id="s-url" placeholder="https://generativelanguage.googleapis.com/v1beta/openai/chat/completions">
    <hr style="border:none;border-top:1px solid var(--border);margin:4px 0">
    <strong style="font-size:.86rem">Network & Wake-on-LAN</strong>
    <input id="s-mac" placeholder="Primary PC WoL MAC (e.g. 00:11:22:33:44:55)">
    <input id="s-bcast" placeholder="LAN Broadcast IP (blank = auto-detect)">
    <input id="s-cf-url" placeholder="Cloudflare Tunnel URL (optional, e.g. https://sentinel.example.com)">
    <hr style="border:none;border-top:1px solid var(--border);margin:4px 0">
    <strong style="font-size:.86rem">Cloudflare IPv6 DDNS (AAAA)</strong>
    <label style="font-size:.76rem;color:var(--muted);display:flex;align-items:center;gap:6px"><input id="s-ddns-en" type="checkbox" style="width:auto"> Enable Auto-Update (every 5 min)</label>
    <input id="s-cf-token" type="password" placeholder="Cloudflare API Token (Zone:DNS:Edit)">
    <input id="s-cf-zone" placeholder="Cloudflare Zone ID">
    <input id="s-cf-rec" placeholder="Record Name (e.g. home.example.com)">
    <div id="s-cf-st" style="font-size:.74rem;color:var(--muted)"></div>
    <hr style="border:none;border-top:1px solid var(--border);margin:4px 0">
    <strong style="font-size:.86rem">Telegram Bot (Optional Remote Chat)</strong>
    <input id="s-tg-token" type="password" placeholder="Telegram Bot Token">
    <input id="s-tg-chat" placeholder="Allowed Telegram Chat ID">
    <div class="row" style="justify-content:flex-end;margin-top:6px">
      <button class="btn sec" onclick="closeSettings()">Cancel</button>
      <button class="btn" onclick="saveSettings()">Save</button>
    </div>
  </div>
</div>

<!-- Service Inspector Modal -->
<div class="modal-bg" id="svc-modal">
  <div class="modal" style="max-width:640px">
    <div class="row" style="justify-content:space-between">
      <strong id="svc-m-title">Service</strong>
      <span class="pill" id="svc-m-st">...</span>
    </div>
    <pre class="logbox" id="svc-m-logs">Loading logs...</pre>
    <div class="row" style="justify-content:flex-end">
      <button class="btn sec sm" onclick="loadSvcLogs(curSvc)">Refresh Logs</button>
      <button class="btn sm" style="background:var(--warn);color:#000" onclick="restartSvc()">Restart Service</button>
      <button class="btn sec sm" onclick="document.getElementById('svc-modal').classList.remove('open')">Close</button>
    </div>
  </div>
</div>

<script>
function esc(s){return String(s).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]))}
function fmtMd(s){return esc(s).replace(/\*\*(.+?)\*\*/g,'<b>$1</b>').replace(/`([^`]+)`/g,'<code>$1</code>')}
function addMsg(role,text,tools=[]){
  const box=document.getElementById('chat-box');
  const d=document.createElement('div');
  d.className='msg '+(role==='user'?'user':'bot');
  let html=fmtMd(text);
  if(tools&&tools.length){
    html+='<div class="tools">'+tools.filter(Boolean).map(t=>`<span class="tbadge">${esc(t)}</span>`).join('')+'</div>';
  }
  d.innerHTML=html;
  box.appendChild(d);
  box.scrollTop=box.scrollHeight;
}
function switchTab(id,el){
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
  document.querySelectorAll('.pane').forEach(p=>p.classList.remove('active'));
  el.classList.add('active');
  document.getElementById('pane-'+id).classList.add('active');
}
async function ask(q){document.getElementById('chat-input').value=q;await sendChat();}
async function sendChat(){
  const inp=document.getElementById('chat-input');
  const msg=inp.value.trim(); if(!msg)return;
  inp.value=''; addMsg('user',msg);
  document.getElementById('chat-mode').textContent='Thinking...';
  try{
    const r=await fetch('/api/chat',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({message:msg})});
    const d=await r.json();
    addMsg('bot',d.reply||'Done.',d.tools_used||[]);
    document.getElementById('chat-mode').textContent=d.mode||'Edge';
  }catch(e){addMsg('bot','Error: '+e);}
}
async function wakeDevice(target,name){
  const r=await fetch('/api/wol',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target})});
  const d=await r.json();
  addMsg('bot',`Wake-on-LAN sent to **${name}** (\`${(d.sent_to||[]).join(', ')}\`)`,['wake_on_lan']);
}
async function addDpi(){
  const dom=document.getElementById('dpi-add').value.trim(); if(!dom)return;
  document.getElementById('dpi-add').value='';
  await fetch('/api/autodpi',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'add',domain:dom})});
  loadAutoDpi();
}
async function removeDpi(dom){
  await fetch('/api/autodpi',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'remove',domain:dom})});
  loadAutoDpi();
}
async function pubMqtt(){
  const topic=document.getElementById('m-topic').value.trim();
  const payload=document.getElementById('m-payload').value.trim();
  if(!topic)return;
  await fetch('/api/mqtt',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({topic,payload})});
  refreshAll();
}
async function addRule(){
  const body={
    action:'add',
    name:document.getElementById('r-name').value.trim()||'Custom Rule',
    topic_filter:document.getElementById('r-topic').value.trim(),
    condition_val:document.getElementById('r-cond').value.trim(),
    action_type:document.getElementById('r-type').value,
    action_target:document.getElementById('r-target').value.trim(),
    action_payload:document.getElementById('r-payload').value.trim()
  };
  if(!body.topic_filter||!body.action_target)return;
  await fetch('/api/rules',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  ['r-name','r-topic','r-cond','r-target','r-payload'].forEach(id=>document.getElementById(id).value='');
  refreshAll();
}
async function delRule(id){
  await fetch('/api/rules',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'delete',rule_id:id})});
  refreshAll();
}
async function loadAutoDpi(){
  const [ad,an]=await Promise.all([fetch('/api/autodpi').then(r=>r.json()),fetch('/api/analytics').then(r=>r.json())]);
  document.getElementById('dpi-tags').innerHTML=(ad.domains||[]).map(d=>`<span class="dtag">${esc(d)}<button onclick="removeDpi('${esc(d)}')">×</button></span>`).join('')||'<span style="color:var(--muted)">No domains</span>';
  document.getElementById('top-blocked').innerHTML=(an.top_blocked||[]).slice(0,6).map(x=>`<div class="row" style="justify-content:space-between"><span><code>${esc(x.domain)}</code></span><span>${x.count}</span></div>`).join('');
  document.getElementById('top-clients').innerHTML=(an.top_clients||[]).slice(0,6).map(x=>`<div class="row" style="justify-content:space-between"><span><b>${esc(x.name)}</b></span><span>${x.count} (${x.blocked} blk)</span></div>`).join('');
}
let curSvc='';
async function openSvc(name){
  curSvc=name;
  document.getElementById('svc-m-title').textContent=name;
  document.getElementById('svc-m-logs').textContent='Loading logs...';
  document.getElementById('svc-modal').classList.add('open');
  loadSvcLogs(name);
}
async function loadSvcLogs(name){
  const d=await fetch('/api/service?name='+encodeURIComponent(name)+'&lines=30').then(r=>r.json());
  document.getElementById('svc-m-st').textContent=d.status||'?';
  document.getElementById('svc-m-logs').textContent=d.logs||'No logs';
}
async function restartSvc(){
  if(!curSvc)return;
  document.getElementById('svc-m-st').textContent='restarting...';
  await fetch('/api/service',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({service:curSvc,action:'restart'})});
  setTimeout(()=>{loadSvcLogs(curSvc);refreshAll();},1800);
}
async function probeDpi(){
  const dom=document.getElementById('dpi-probe').value.trim(); if(!dom)return;
  const el=document.getElementById('dpi-probe-res');
  el.textContent='Probing '+dom+' (Raw TLS vs Zapret TLS)...';
  const d=await fetch('/api/autodpi',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'probe',domain:dom})}).then(r=>r.json());
  el.innerHTML=`<b>${esc(d.domain)}</b>: <span class="pill ${d.verdict==='OPEN'?'ok':'warn'}">${esc(d.verdict)}</span> Raw: ${d.raw_ok?'OK':'FAIL'} (${d.raw_ms}ms) | Zapret: ${d.zapret_ok?'OK':'FAIL'} (${d.zapret_ms}ms)`;
}
async function toggleExempt(ip,exempt){
  await fetch('/api/exemptions',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip,exempt})});
  refreshAll();
}
async function syncDdns(){
  const d=await fetch('/api/ddns/sync',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'}).then(r=>r.json());
  addMsg('bot',`Cloudflare IPv6 DDNS: **${d.status}** ${d.ipv6?`(\`${d.ipv6}\`)`:(d.message||'')}`,['ddns']);
}
function drawSpark(svgId,vals,color){
  const svg=document.getElementById(svgId); if(!svg)return;
  const clean=vals.filter(v=>v>=0);
  if(!clean.length){svg.innerHTML='';return;}
  const min=Math.min(...clean)*0.95, max=Math.max(...clean)*1.05+0.1;
  const pts=clean.map((v,i)=>{
    const x=clean.length===1?60:(i/(clean.length-1))*120;
    const y=35-((v-min)/(max-min))*31;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(' ');
  svg.innerHTML=`<polyline fill="none" stroke="${color}" stroke-width="2" points="${pts}"/>`;
}
async function refreshAll(){
  const [st,hl,dv,rm,ex,mt]=await Promise.all([
    fetch('/api/status').then(r=>r.json()),
    fetch('/api/health').then(r=>r.json()),
    fetch('/api/devices').then(r=>r.json()),
    fetch('/api/remote').then(r=>r.json()),
    fetch('/api/exemptions').then(r=>r.json()),
    fetch('/api/metrics').then(r=>r.json())
  ]);
  const t=st.telemetry||{}, m=t.memory||{}, p=st.pihole||{};
  document.getElementById('k-cpu').textContent=`${t.arm_clock||'?'} / ${t.cpu_temp||'?'}`;
  document.getElementById('k-ram').textContent=`${m.used_mb||'?'}/${m.total_mb||'?'}M (Sw ${m.swap_used_mb||0}M)`;
  document.getElementById('k-pi').textContent=`${p.dns_queries_today||0} (${p.ads_percentage_today||0}%)`;
  document.getElementById('p-svcs').textContent=`Services: ${hl.healthy_count}/${hl.total_services}`;
  document.getElementById('p-svcs').className='pill '+(hl.healthy_count===hl.total_services?'ok':'warn');
  document.getElementById('p-ipv6').textContent=`IPv6: ${hl.ipv6_global&&hl.ipv6_global!=='None'?'Active':'Off'}`;
  document.getElementById('svc-grid').innerHTML=Object.entries(hl.services||{}).map(([k,v])=>`<div class="svc" onclick="openSvc('${esc(k)}')"><span>${esc(k)}</span><span class="sdot ${v==='active'?'on':'off'}"></span></div>`).join('');
  document.getElementById('anomalies-box').innerHTML=(hl.anomalies||[]).length?'⚠ '+hl.anomalies.map(esc).join(' • '):'✓ All systems nominal';
  document.getElementById('remote-summary').textContent=`Tailscale: ${rm.tailscale?.ip||'?'} (Exit Node) | Cloudflare: ${rm.cloudflared?.connections||'?'}`;
  const pts=mt.points||[];
  if(pts.length){
    const last=pts[pts.length-1];
    document.getElementById('sp-temp-v').textContent=`${last.cpu_temp}°C`;
    document.getElementById('sp-ram-v').textContent=`${last.ram_pct}%`;
    document.getElementById('sp-ping-v').textContent=`${last.ping4_ms>0?last.ping4_ms:'-'} / ${last.ping6_ms>0?last.ping6_ms:'-'}ms`;
    drawSpark('sp-temp',pts.map(x=>x.cpu_temp),'#f59e0b');
    drawSpark('sp-ram',pts.map(x=>x.ram_pct),'#818cf8');
    drawSpark('sp-ping',pts.map(x=>x.ping6_ms>0?x.ping6_ms:x.ping4_ms),'#38bdf8');
  }
  const exSet=new Set(ex.exempt_ips||[]);
  document.getElementById('dev-tbody').innerHTML=(dv.devices||[]).map(d=>{
    const isEx=exSet.has(d.ip);
    return `<tr><td><b>${esc(d.name)}</b>${d.pinned?' 📌':''}</td><td><code>${esc(d.ip)}</code></td><td><span class="sdot ${d.online?'on':'off'}"></span> ${d.online?'On':'Off'}</td><td>${d.ip?`<button class="btn sec sm" style="border-color:${isEx?'var(--ok)':'var(--border)'};color:${isEx?'var(--ok)':'var(--muted)'}" onclick="toggleExempt('${esc(d.ip)}',${!isEx})">${isEx?'Exempt':'Auto-DPI'}</button>`:'-'}</td><td>${d.wol_capable?`<button class="btn sm" onclick="wakeDevice('${esc(d.mac)}','${esc(d.name)}')">Wake</button>`:'-'}</td></tr>`;
  }).join('');
  const aut=st.automation||{};
  document.getElementById('rules-list').innerHTML=(aut.rules||[]).map(r=>`<div class="svc"><span><b>${esc(r.name)}</b> (<code>${esc(r.topic_filter)}</code> → ${esc(r.action_type)}: <code>${esc(r.action_target)}</code>)</span><span class="row" style="gap:6px"><span>${r.triggered_count}x</span><button class="btn sec sm" style="color:var(--bad)" onclick="delRule(${r.id})">×</button></span></div>`).join('');
  document.getElementById('mqtt-log').innerHTML=(aut.recent_mqtt||[]).map(e=>`<div>[${esc(e.ts)}] <code>${esc(e.topic)}</code> = ${esc(e.payload)}</div>`).join('')||'No recent events';
  loadAutoDpi();
}
async function openSettings(){
  const d=await fetch('/api/config').then(r=>r.json());
  const s=d.settings||{};
  document.getElementById('s-provider').value=s.llm_provider||'gemini';
  document.getElementById('s-model').value=s.llm_model||'gemini-2.5-flash';
  document.getElementById('s-key').value=s.llm_api_key||'';
  document.getElementById('s-url').value=s.llm_base_url||'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions';
  document.getElementById('s-mac').value=s.laptop_mac||'';
  document.getElementById('s-bcast').value=s.lan_broadcast||'';
  document.getElementById('s-cf-url').value=s.cf_tunnel_url||'';
  document.getElementById('s-ddns-en').checked=(s.cf_ddns_enabled==='1');
  document.getElementById('s-cf-token').value=s.cf_api_token||'';
  document.getElementById('s-cf-zone').value=s.cf_zone_id||'';
  document.getElementById('s-cf-rec').value=s.cf_record_name||'';
  document.getElementById('s-cf-st').textContent='DDNS Status: '+(s.cf_last_status||'Not configured');
  document.getElementById('s-tg-token').value=s.telegram_bot_token||'';
  document.getElementById('s-tg-chat').value=s.telegram_chat_id||'';
  document.getElementById('settings-modal').classList.add('open');
}
function closeSettings(){document.getElementById('settings-modal').classList.remove('open');}
async function saveSettings(){
  const body={
    llm_provider:document.getElementById('s-provider').value,
    llm_model:document.getElementById('s-model').value.trim(),
    llm_api_key:document.getElementById('s-key').value.trim(),
    llm_base_url:document.getElementById('s-url').value.trim(),
    laptop_mac:document.getElementById('s-mac').value.trim(),
    lan_broadcast:document.getElementById('s-bcast').value.trim(),
    cf_tunnel_url:document.getElementById('s-cf-url').value.trim(),
    cf_ddns_enabled:document.getElementById('s-ddns-en').checked?'1':'0',
    cf_api_token:document.getElementById('s-cf-token').value.trim(),
    cf_zone_id:document.getElementById('s-cf-zone').value.trim(),
    cf_record_name:document.getElementById('s-cf-rec').value.trim(),
    telegram_bot_token:document.getElementById('s-tg-token').value.trim(),
    telegram_chat_id:document.getElementById('s-tg-chat').value.trim()
  };
  await fetch('/api/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  closeSettings();
  loadInit();
}
async function loadInit(){
  const d=await fetch('/api/config').then(r=>r.json());
  const s=d.settings||{};
  document.getElementById('p-llm').textContent=s.llm_api_key_set?`AI: ${s.llm_model||'Gemini'}`:'AI: Edge Router';
  const box=document.getElementById('chat-box'); box.innerHTML='';
  if((d.history||[]).length){
    d.history.forEach(h=>addMsg(h.role==='user'?'user':'bot',h.content,(h.tools_used||'').split(',').filter(Boolean)));
  }else{
    addMsg('bot','Welcome to **Pi-Zero Sentinel v2**! Click **Gemini / Settings** to add your Gemini API key, or use the quick chips below.');
  }
  refreshAll();
}
loadInit();
setInterval(refreshAll, 30000);
</script>
</body>
</html>
"""


class AgentHTTPHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _send_json(self, obj, code=200):
        data = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.end_headers()

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()

    def do_GET(self):
        if self.path == "/" or self.path.startswith("/index.html"):
            body = INDEX_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/api/remote":
            self._send_json(tool_remote_access_status())
        elif self.path == "/api/health":
            self._send_json(tool_health_audit())
        elif self.path == "/api/devices":
            self._send_json(tool_lan_devices())
        elif self.path == "/api/autodpi":
            self._send_json(tool_auto_dpi("status"))
        elif self.path == "/api/analytics":
            self._send_json(tool_pihole_analytics(24))
        elif self.path == "/api/exemptions":
            self._send_json(tool_autodpi_exemptions("list"))
        elif self.path == "/api/metrics":
            self._send_json(tool_get_metrics())
        elif self.path.startswith("/api/service"):
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            svc = (qs.get("name") or ["pi-agent"])[0]
            lines = int((qs.get("lines") or ["30"])[0])
            self._send_json(tool_service_logs(svc, lines))
        elif self.path == "/api/status":
            self._send_json({
                "telemetry": tool_get_system_telemetry(),
                "pihole": tool_pihole_control("status"),
                "automation": tool_automation_rules("list")
            })
        elif self.path == "/api/config":
            with DB_LOCK:
                conn = sqlite3.connect(DB_PATH)
                c = conn.cursor()
                c.execute("SELECT role, content, tools_used FROM chat_history ORDER BY id ASC LIMIT 30")
                hist = [{"role": r[0], "content": r[1], "tools_used": r[2]} for r in c.fetchall()]
                conn.close()
            self._send_json({"settings": get_settings(mask_secrets=True), "history": hist})
        elif self.path == "/mcp" or self.path == "/mcp/tools":
            self._send_json({"protocol": "MCP-2026", "server": "pi-zero-sentinel", "tools": TOOLS_SCHEMA})
        else:
            self._send_json({"error": "Not found"}, 404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else "{}"
        try:
            body = json.loads(raw)
        except Exception:
            body = {}

        if self.path == "/api/chat":
            self._send_json(run_agent_chat(body.get("message", "status")))
        elif self.path == "/api/wol":
            self._send_json(send_wol_packet(body.get("target") or body.get("mac") or ""))
        elif self.path == "/api/autodpi":
            self._send_json(tool_auto_dpi(body.get("action", "status"), body.get("domain", "")))
        elif self.path == "/api/service":
            self._send_json(tool_service_restart(body.get("service", "")))
        elif self.path == "/api/exemptions":
            self._send_json(tool_autodpi_exemptions("set", body.get("ip", ""), bool(body.get("exempt", True))))
        elif self.path == "/api/ddns/sync":
            self._send_json(sync_cloudflare_ddns(force=True))
        elif self.path == "/api/mqtt":
            self._send_json(tool_mqtt_publish(body.get("topic", "home/test"), body.get("payload", "1")))
        elif self.path == "/api/rules":
            allowed = {"action", "name", "topic_filter", "condition_val", "action_type", "action_target", "action_payload", "rule_id"}
            self._send_json(tool_automation_rules(**{k: v for k, v in body.items() if k in allowed}))
        elif self.path == "/api/config":
            update_settings(body)
            self._send_json({"status": "saved"})
        elif self.path == "/mcp":
            rpc_id = body.get("id", 1)
            method = body.get("method", "")
            params = body.get("params") or {}
            if method == "initialize":
                self._send_json({
                    "jsonrpc": "2.0", "id": rpc_id,
                    "result": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "pi-zero-sentinel", "version": "2026.12.0"}
                    }
                })
            elif method == "tools/list":
                mcp_tools = [
                    {"name": t["function"]["name"], "description": t["function"]["description"], "inputSchema": t["function"]["parameters"]}
                    for t in TOOLS_SCHEMA
                ]
                self._send_json({"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": mcp_tools}})
            elif method == "tools/call":
                out = execute_tool(params.get("name", ""), params.get("arguments") or {})
                self._send_json({"jsonrpc": "2.0", "id": rpc_id, "result": {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]}})
            else:
                self._send_json({"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": TOOLS_SCHEMA}})
        else:
            self._send_json({"error": "Unknown endpoint"}, 404)


if __name__ == "__main__":
    init_db()
    threading.Thread(target=mqtt_bus.loop_forever, daemon=True).start()
    threading.Thread(target=telegram_poller, daemon=True).start()
    threading.Thread(target=background_monitors, daemon=True).start()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), AgentHTTPHandler)
    print(f"Pi-Zero Sentinel v2.1 (2026.12) listening on 0.0.0.0:{PORT}")
    server.serve_forever()
