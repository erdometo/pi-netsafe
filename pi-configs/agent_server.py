#!/usr/bin/env python3
"""
Pi-Zero Sentinel v2 (2026.12) — AI Agent Harness, LAN/WoL Manager, Auto-DPI Controller,
Pi-hole Analytics, MQTT Automation Engine & MCP Server.
Lightweight (<20 MB RAM), zero external pip dependencies, designed for Raspberry Pi Zero (ARMv6).
"""

import io
import json
import os
import re
import shutil
import socket
import sqlite3
import ssl
import struct
import subprocess
import tarfile
import tempfile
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
WG_CONF_PATH = "/etc/wireguard/wg0.conf"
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
        c.execute("""
            CREATE TABLE IF NOT EXISTS known_macs (
                mac TEXT PRIMARY KEY,
                first_seen TEXT,
                last_seen TEXT,
                ip TEXT,
                name TEXT
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT,
                level TEXT,
                message TEXT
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
            "wg_endpoint": "",
            "daily_digest_enabled": "0",
            "daily_digest_hour": "21",
            "daily_digest_last_day": "",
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
    raw_states = sh("systemctl is-active " + " ".join(CORE_SERVICES) + " 2>/dev/null").splitlines()
    services = {
        svc: (raw_states[i].strip() if i < len(raw_states) and raw_states[i].strip() else "inactive")
        for i, svc in enumerate(CORE_SERVICES)
    }
    healthy_count = sum(1 for v in services.values() if v == "active")

    # IPv6 & link speed (auto-detected LAN interface)
    iface = _detect_lan_iface()
    eth_speed = ""
    try:
        eth_speed = open(f"/sys/class/net/{iface}/speed").read().strip()
    except Exception:
        pass
    ipv6_addr = sh(f"ip -6 -o addr show dev {iface} scope global | awk '{{print $4}}' | head -n 1")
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
    # Fast native /proc & /sys reads (zero subprocesses)
    temp = "N/A"
    try:
        temp = f"{int(open('/sys/class/thermal/thermal_zone0/temp').read().strip())/1000:.1f}'C"
    except Exception:
        pass
    arm_clk = "N/A"
    try:
        arm_clk = f"{int(open('/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq').read().strip()) // 1000} MHz"
    except Exception:
        pass
    mem_info = {}
    try:
        mi = {}
        with open("/proc/meminfo") as f:
            for line in f:
                k, v = line.split(":", 1)
                mi[k] = int(v.strip().split()[0]) // 1024
        total = mi.get("MemTotal", 0)
        free = mi.get("MemFree", 0)
        avail = mi.get("MemAvailable", free)
        mem_info = {
            "total_mb": total,
            "used_mb": max(0, total - avail),
            "free_mb": free,
            "available_mb": avail,
            "swap_total_mb": mi.get("SwapTotal", 0),
            "swap_used_mb": max(0, mi.get("SwapTotal", 0) - mi.get("SwapFree", 0)),
        }
    except Exception:
        pass
    disk = {}
    try:
        st = os.statvfs("/")
        tot_b = st.f_blocks * st.f_frsize
        free_b = st.f_bavail * st.f_frsize
        used_b = tot_b - (st.f_bfree * st.f_frsize)
        pct = int(round((used_b / tot_b) * 100)) if tot_b else 0
        disk = {
            "size": f"{tot_b/1073741824:.1f}G",
            "used": f"{used_b/1073741824:.1f}G",
            "avail": f"{free_b/1073741824:.1f}G",
            "percent": f"{pct}%",
        }
    except Exception:
        pass
    uptime = ""
    try:
        secs = int(float(open("/proc/uptime").read().split()[0]))
        d, rem = divmod(secs, 86400)
        h, rem = divmod(rem, 3600)
        m = rem // 60
        parts = []
        if d:
            parts.append(f"{d} day{'s' if d != 1 else ''}")
        if h:
            parts.append(f"{h} hour{'s' if h != 1 else ''}")
        parts.append(f"{m} minute{'s' if m != 1 else ''}")
        uptime = "up " + ", ".join(parts)
    except Exception:
        pass
    load = []
    try:
        load = open("/proc/loadavg").read().split()[:3]
    except Exception:
        pass
    cc = ""
    try:
        cc = open("/proc/sys/net/ipv4/tcp_congestion_control").read().strip()
    except Exception:
        pass

    # Single batched shell call for vcgencmd + systemd + global IPv6
    iface = _detect_lan_iface()
    batch = sh(
        f"vcgencmd measure_volts core 2>/dev/null; echo '---'; "
        f"vcgencmd get_throttled 2>/dev/null; echo '---'; "
        f"systemctl is-active zapret-gateway 2>/dev/null || echo inactive; echo '---'; "
        f"ip -6 -o addr show dev {iface} scope global | awk '{{print $4}}' | head -n 1"
    ).split("---")
    volts = (batch[0].strip().replace("volt=", "") if len(batch) > 0 else "")
    throttled = (batch[1].strip().replace("throttled=", "") if len(batch) > 1 else "")
    zapret = (batch[2].strip() if len(batch) > 2 else "inactive") or "inactive"
    ipv6 = (batch[3].strip() if len(batch) > 3 else "")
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
        states = sh("systemctl is-active pihole-FTL unbound 2>/dev/null").splitlines()
        ftl = states[0].strip() if len(states) > 0 and states[0].strip() else "inactive"
        unbound = states[1].strip() if len(states) > 1 and states[1].strip() else "inactive"
        out = "Pi-hole FTL is active" if ftl == "active" else f"Pi-hole FTL is {ftl}"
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


def log_alert(level: str, message: str):
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    with DB_LOCK:
        conn = sqlite3.connect(DB_PATH)
        conn.execute("INSERT INTO alerts (ts, level, message) VALUES (?, ?, ?)", (ts, level, message))
        conn.execute("DELETE FROM alerts WHERE id NOT IN (SELECT id FROM alerts ORDER BY id DESC LIMIT 60)")
        conn.commit()
        conn.close()


def tool_get_alerts(limit=25):
    with DB_LOCK:
        conn = sqlite3.connect(DB_PATH)
        rows = conn.execute("SELECT id, ts, level, message FROM alerts ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()
        conn.close()
    return {"alerts": [{"id": r[0], "ts": r[1], "level": r[2], "message": r[3]} for r in rows]}


def tool_dns_recent_queries(limit=60, search="", blocked_only=False, client=""):
    res = {"queries": []}
    if not os.path.exists(PIHOLE_FTL_DB):
        return res
    try:
        ip_map = {d["ip"]: d["name"] for d in tool_lan_devices().get("devices", []) if d.get("ip") and d.get("name") != "unknown"}
        conn = sqlite3.connect(f"file:{PIHOLE_FTL_DB}?mode=ro", uri=True, timeout=5)
        sql = "SELECT timestamp, client, domain, type, status FROM queries WHERE 1=1"
        params = []
        if blocked_only:
            sql += " AND status IN (1,4,5,6,7,8,9,10,11)"
        if search:
            sql += " AND domain LIKE ?"
            params.append(f"%{search.strip()}%")
        if client:
            sql += " AND client = ?"
            params.append(client.strip())
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(max(5, min(int(limit), 150)))
        type_names = {1: "A", 2: "AAAA", 3: "ANY", 4: "SRV", 5: "SOA", 6: "PTR", 7: "TXT", 8: "NAPTR", 9: "MX", 10: "DS", 11: "RRSIG", 12: "DNSKEY", 13: "NS", 14: "OTHER", 15: "SVCB", 16: "HTTPS"}
        for ts, cl, dom, qtype, st in conn.execute(sql, params):
            blk = st in (1, 4, 5, 6, 7, 8, 9, 10, 11)
            res["queries"].append({
                "ts": time.strftime("%H:%M:%S", time.localtime(int(ts))),
                "client": cl,
                "client_name": ip_map.get(cl, cl),
                "domain": dom,
                "type": type_names.get(qtype, str(qtype)),
                "status": st,
                "blocked": blk
            })
        conn.close()
    except Exception as e:
        res["error"] = str(e)
    return res


def tool_dhcp_pin(mac: str, ip: str, name: str):
    mac = (mac or "").strip().upper()
    ip = (ip or "").strip()
    name = re.sub(r"[^a-zA-Z0-9_-]", "", (name or "").strip())
    if not re.match(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$", mac):
        return {"status": "error", "message": f"Invalid MAC: {mac}"}
    if not re.match(r"^\d+\.\d+\.\d+\.\d+$", ip):
        return {"status": "error", "message": f"Invalid IP: {ip}"}
    if not name:
        return {"status": "error", "message": "Device name is required"}
    if not os.path.exists(PIHOLE_TOML):
        return {"status": "error", "message": "pihole.toml not found"}
    try:
        shutil.copy2(PIHOLE_TOML, PIHOLE_TOML + ".bak_sentinel")
        txt = open(PIHOLE_TOML, "r", encoding="utf-8").read()
        pattern = re.compile(r'(  hosts = \[)(.*?)(\] ### CHANGED, default = \[\])', re.DOTALL)
        matches = list(pattern.finditer(txt))
        if len(matches) < 2:
            return {"status": "error", "message": "Could not locate [dns] and [dhcp] hosts blocks in pihole.toml"}

        # Parse & update [dns] hosts (match 0)
        dns_items = re.findall(r'"([^"]+)"', matches[0].group(2))
        dns_items = [x for x in dns_items if not x.startswith(ip + " ") and x.split()[-1].lower() != name.lower()]
        dns_items.append(f"{ip} {name}")
        dns_block = matches[0].group(1) + "\n" + ",\n".join(f'    "{x}"' for x in dns_items) + "\n  " + matches[0].group(3)

        # Parse & update [dhcp] hosts (match 1)
        dhcp_items = re.findall(r'"([^"]+)"', matches[1].group(2))
        dhcp_items = [x for x in dhcp_items if not x.upper().startswith(mac + ",") and f",{ip}," not in x]
        dhcp_items.append(f"{mac},{ip},{name},infinite")
        dhcp_block = matches[1].group(1) + "\n" + ",\n".join(f'    "{x}"' for x in dhcp_items) + "\n  " + matches[1].group(3)

        new_txt = txt[:matches[0].start()] + dns_block + txt[matches[0].end():matches[1].start()] + dhcp_block + txt[matches[1].end():]
        open(PIHOLE_TOML, "w", encoding="utf-8").write(new_txt)
        sh("systemctl restart pihole-FTL", timeout=12)
        log_alert("info", f"Pinned {name} ({mac}) -> {ip}")
        return {"status": "ok", "mac": mac, "ip": ip, "name": name}
    except Exception as e:
        return {"status": "error", "message": str(e)}


def tool_wg_peers(action="list", name="", pubkey="", endpoint=""):
    svc = sh("systemctl is-active wg-quick@wg0 2>/dev/null") or "inactive"
    srv_pub = sh("wg show wg0 public-key 2>/dev/null") or ""
    srv_port = sh("wg show wg0 listen-port 2>/dev/null") or "51820"
    name_map = {}
    if os.path.exists(WG_CONF_PATH):
        cur_name = "Peer"
        for line in open(WG_CONF_PATH, "r", encoding="utf-8"):
            s = line.strip()
            if s.startswith("#") and len(s) > 1:
                cur_name = s[1:].strip()
            elif s.lower().startswith("publickey"):
                pk = s.split("=", 1)[1].strip()
                name_map[pk] = cur_name
                cur_name = "Peer"

    if action == "add":
        clean_name = re.sub(r"[^a-zA-Z0-9 _-]", "", (name or "Mobile").strip()) or "Mobile"
        if not os.path.exists(WG_CONF_PATH):
            return {"status": "error", "message": "/etc/wireguard/wg0.conf not found"}
        txt = open(WG_CONF_PATH, "r", encoding="utf-8").read()
        used = set(int(x) for x in re.findall(r"10\.66\.66\.(\d+)", txt))
        nxt = 2
        while nxt in used and nxt < 250:
            nxt += 1
        cli_priv = sh("wg genkey", timeout=5)
        cli_pub = sh(f"printf '%s' '{cli_priv}' | wg pubkey", timeout=5)
        if not (cli_priv and cli_pub and srv_pub):
            return {"status": "error", "message": "Failed to generate WireGuard keys"}
        peer_block = f"\n[Peer]\n# {clean_name}\nPublicKey = {cli_pub}\nAllowedIPs = 10.66.66.{nxt}/32, fd42:42:42::{nxt}/128\n"
        with open(WG_CONF_PATH, "a", encoding="utf-8") as f:
            f.write(peer_block)
        sh("bash -c 'wg syncconf wg0 <(wg-quick strip wg0)' 2>/dev/null || systemctl restart wg-quick@wg0", timeout=8)

        ep = (endpoint or "").strip() or get_settings().get("wg_endpoint", "").strip()
        if not ep:
            rec = get_settings().get("cf_record_name", "").strip()
            if rec:
                ep = f"{rec}:{srv_port}"
            else:
                g6 = sh(f"ip -6 -o addr show dev {_detect_lan_iface()} scope global | awk '{{print $4}}' | cut -d/ -f1 | head -n 1")
                ep = f"[{g6}]:{srv_port}" if g6 else f"{_detect_local_ip()}:{srv_port}"
        cli_conf = (
            f"[Interface]\nPrivateKey = {cli_priv}\nAddress = 10.66.66.{nxt}/32, fd42:42:42::{nxt}/128\n"
            f"DNS = 10.66.66.1\nMTU = 1412\n\n"
            f"[Peer]\nPublicKey = {srv_pub}\nEndpoint = {ep}\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n"
        )
        qr_svg = ""
        try:
            proc = subprocess.run(["qrencode", "-t", "SVG", "-o", "-"], input=cli_conf, text=True, capture_output=True, timeout=6)
            if proc.returncode == 0:
                qr_svg = proc.stdout
        except Exception:
            pass
        log_alert("info", f"Added WireGuard peer {clean_name} (10.66.66.{nxt})")
        return {"status": "added", "name": clean_name, "ip": f"10.66.66.{nxt}", "pubkey": cli_pub, "config": cli_conf, "qr_svg": qr_svg}

    if action == "delete" and pubkey:
        if not os.path.exists(WG_CONF_PATH):
            return {"status": "error", "message": "wg0.conf not found"}
        txt = open(WG_CONF_PATH, "r", encoding="utf-8").read()
        blocks = re.split(r"(?=\[Peer\])", txt)
        kept = [b for b in blocks if pubkey.strip() not in b]
        if len(kept) == len(blocks):
            return {"status": "not_found"}
        open(WG_CONF_PATH, "w", encoding="utf-8").write("".join(kept))
        sh("bash -c 'wg syncconf wg0 <(wg-quick strip wg0)' 2>/dev/null || systemctl restart wg-quick@wg0", timeout=8)
        log_alert("info", f"Removed WireGuard peer {name_map.get(pubkey.strip(), pubkey[:8])}")
        return {"status": "deleted", "pubkey": pubkey}

    peers = []
    dump = sh("wg show wg0 dump 2>/dev/null", timeout=4)
    now = int(time.time())
    for line in dump.splitlines()[1:]:
        p = line.split("\t")
        if len(p) >= 7:
            pk, ep, allowed, hs, rx, tx = p[0], p[2], p[3], int(p[4] or 0), int(p[5] or 0), int(p[6] or 0)
            age = (now - hs) if hs > 0 else -1
            peers.append({
                "name": name_map.get(pk, pk[:10] + "..."),
                "pubkey": pk,
                "endpoint": ep if ep != "(none)" else "-",
                "allowed_ips": allowed,
                "handshake_age": age,
                "online": 0 <= age < 180,
                "rx_mb": round(rx / 1048576.0, 2),
                "tx_mb": round(tx / 1048576.0, 2)
            })
    return {"service": svc, "server_pubkey": srv_pub, "listen_port": srv_port, "peers": peers}


def build_backup_tar_gz() -> bytes:
    buf = io.BytesIO()
    files = [
        PIHOLE_TOML,
        "/etc/unbound/unbound.conf.d/pi.conf",
        AUTODPI_CONFIG,
        AUTODPI_BLOCKED,
        WG_CONF_PATH,
        NETSAFE_CONF,
        EXEMPT_LIST_PATH,
        "/opt/zapret/autohostlist.txt",
    ]
    tmp_db = None
    try:
        fd, tmp_db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        with DB_LOCK:
            src = sqlite3.connect(DB_PATH)
            dst = sqlite3.connect(tmp_db)
            src.backup(dst)
            dst.close()
            src.close()
    except Exception:
        tmp_db = None

    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for f in files:
            if os.path.exists(f):
                try:
                    tar.add(f, arcname=f.lstrip("/"))
                except Exception:
                    pass
        if tmp_db and os.path.exists(tmp_db):
            tar.add(tmp_db, arcname="opt/pi-agent/pi_agent.db")
    if tmp_db and os.path.exists(tmp_db):
        try:
            os.remove(tmp_db)
        except Exception:
            pass
    return buf.getvalue()


def tool_backup_to_usb():
    mounts = []
    for base in ("/mnt", "/media"):
        if os.path.isdir(base):
            for entry in os.listdir(base):
                full = os.path.join(base, entry)
                if os.path.ismount(full):
                    mounts.append(full)
    if not mounts:
        return {"status": "error", "message": "No mounted USB drive found under /mnt or /media"}
    target_dir = os.path.join(mounts[0], "pi-netsafe-backups")
    os.makedirs(target_dir, exist_ok=True)
    fname = f"pi-netsafe-backup-{time.strftime('%Y%m%d-%H%M%S')}.tar.gz"
    fpath = os.path.join(target_dir, fname)
    data = build_backup_tar_gz()
    open(fpath, "wb").write(data)
    log_alert("info", f"Saved USB backup: {fpath} ({len(data)//1024} KB)")
    return {"status": "ok", "path": fpath, "size_kb": round(len(data) / 1024.0, 1)}


def tool_run_benchmark():
    p4 = _ping_ms("ping -4 -c 2 -W 2 1.1.1.1")
    p6 = _ping_ms("ping -6 -c 2 -W 2 2606:4700:4700::1111")
    d53 = sh("dig @127.0.0.1 cloudflare.com | awk '/Query time:/ {print $4}'", timeout=4)
    d5336 = sh("dig @127.0.0.1 -p 5336 cloudflare.com | awk '/Query time:/ {print $4}'", timeout=4)
    splice_svc = sh("systemctl is-active sni-splice 2>/dev/null") or "inactive"
    sample_metrics_once()
    return {
        "cf_ipv4_ms": p4,
        "cf_ipv6_ms": p6,
        "pihole_dns_ms": int(d53) if d53.isdigit() else -1,
        "autodpi_dns_ms": int(d5336) if d5336.isdigit() else -1,
        "sni_splice": splice_svc,
        "ts": time.strftime("%H:%M:%S")
    }


def tool_hardware_hub():
    usb_raw = sh("lsusb 2>/dev/null", timeout=4)
    usb_devs = [l.strip() for l in usb_raw.splitlines() if l.strip() and "Linux Foundation" not in l]
    rtl_sdr = any("2838" in l or "RTL2832" in l for l in usb_devs)
    sdr_procs = sh("pgrep -a 'dump1090|readsb|rtl_433|rtl_tcp' 2>/dev/null", timeout=3)
    usb_mounts = []
    for base in ("/mnt", "/media"):
        if os.path.isdir(base):
            for entry in os.listdir(base):
                full = os.path.join(base, entry)
                if os.path.ismount(full):
                    df = sh(f"df -h '{full}' | tail -n 1", timeout=3).split()
                    usb_mounts.append({"path": full, "size": df[1] if len(df) > 4 else "?", "avail": df[3] if len(df) > 4 else "?", "pct": df[4] if len(df) > 4 else "?"})
    with MQTT_LOCK:
        cam_events = [e for e in RECENT_MQTT if "cam" in e["topic"].lower() or "motion" in e["topic"].lower() or "rtl" in e["topic"].lower()][:5]
    return {
        "usb_devices": usb_devs,
        "usb_mounts": usb_mounts,
        "rtl_sdr_detected": rtl_sdr,
        "rtl_sdr_procs": sdr_procs or "None",
        "iot_cam_events": cam_events
    }


def check_new_devices():
    devs = tool_lan_devices().get("devices", [])
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    with DB_LOCK:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("SELECT COUNT(*) FROM known_macs")
        seeded = c.fetchone()[0] > 0
        new_found = []
        for d in devs:
            mac = d.get("mac", "").upper()
            if not mac:
                continue
            row = c.execute("SELECT mac FROM known_macs WHERE mac=?", (mac,)).fetchone()
            if not row:
                c.execute("INSERT INTO known_macs (mac, first_seen, last_seen, ip, name) VALUES (?, ?, ?, ?, ?)",
                          (mac, now, now, d.get("ip", ""), d.get("name", "unknown")))
                if seeded:
                    new_found.append(d)
            else:
                c.execute("UPDATE known_macs SET last_seen=?, ip=?, name=? WHERE mac=?",
                          (now, d.get("ip", ""), d.get("name", "unknown"), mac))
        conn.commit()
        conn.close()
    for d in new_found:
        msg = f"🆕 New LAN device joined: {d.get('name','unknown')} ({d.get('ip','?')}, {d.get('mac','?')})"
        log_alert("warn", msg)
        _send_telegram_alert(msg)


def check_daily_digest():
    cfg = get_settings()
    if cfg.get("daily_digest_enabled", "0") != "1":
        return
    today = time.strftime("%Y-%m-%d")
    if cfg.get("daily_digest_last_day", "") == today:
        return
    target_h = int(cfg.get("daily_digest_hour", "21") or 21)
    if int(time.strftime("%H")) != target_h:
        return
    hl = tool_health_audit()
    an = tool_pihole_analytics(24)
    tel = tool_get_system_telemetry()
    msg = (
        f"📊 Pi-NetSafe Daily Digest ({today})\n"
        f"• Services: {hl['healthy_count']}/{hl['total_services']} active ({hl['status']})\n"
        f"• Pi-hole 24h: {an['total_queries']} queries ({an['block_pct']}% blocked)\n"
        f"• CPU Temp: {tel['cpu_temp']} | Uptime: {tel['uptime']}\n"
        f"• IPv6: {hl['ipv6_global']}"
    )
    _send_telegram_alert(msg)
    update_settings({"daily_digest_last_day": today})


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
            msg = f"⚠️ Watchdog: service `{svc}` transitioned active -> {st}!"
            log_alert("bad", msg)
            _send_telegram_alert(msg)
        elif prev and prev != "active" and st == "active":
            msg = f"✅ Watchdog: service `{svc}` recovered (active)."
            log_alert("ok", msg)
            _send_telegram_alert(msg)


def background_monitors():
    time.sleep(2)
    sample_metrics_once()
    check_service_watchdog()
    check_new_devices()
    ticks = 0
    while True:
        time.sleep(60)
        ticks += 1
        try:
            check_service_watchdog()
            check_new_devices()
            check_daily_digest()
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
            "description": "Read recent systemd journalctl logs for any of the 11 core services.",
            "parameters": {
                "type": "object",
                "properties": {
                    "service": {"type": "string", "enum": CORE_SERVICES},
                    "lines": {"type": "integer"}
                },
                "required": ["service"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "dns_recent_queries",
            "description": "Inspect recent live Pi-hole DNS queries (filterable by domain substring, client IP, or blocked_only).",
            "parameters": {
                "type": "object",
                "properties": {
                    "limit": {"type": "integer"},
                    "search": {"type": "string"},
                    "blocked_only": {"type": "boolean"},
                    "client": {"type": "string"}
                }
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "wg_peers",
            "description": "List WireGuard (wg0) VPN peers, add a new peer (returns client config + SVG QR), or delete a peer by pubkey.",
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["list", "add", "delete"]},
                    "name": {"type": "string"},
                    "pubkey": {"type": "string"},
                    "endpoint": {"type": "string"}
                },
                "required": ["action"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "dhcp_pin",
            "description": "Pin a LAN device MAC address to a static IP and local hostname in Pi-hole DHCP.",
            "parameters": {
                "type": "object",
                "properties": {
                    "mac": {"type": "string"},
                    "ip": {"type": "string"},
                    "name": {"type": "string"}
                },
                "required": ["mac", "ip", "name"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "run_benchmark",
            "description": "Run a live IPv4/IPv6 WAN ping, Pi-hole :53 DNS, Auto-DPI :5336 DNS, and sni-splice check.",
            "parameters": {"type": "object", "properties": {}}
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
    elif name == "dns_recent_queries":
        return tool_dns_recent_queries(args.get("limit", 40), args.get("search", ""), bool(args.get("blocked_only", False)), args.get("client", ""))
    elif name == "wg_peers":
        return tool_wg_peers(args.get("action", "list"), args.get("name", ""), args.get("pubkey", ""), args.get("endpoint", ""))
    elif name == "dhcp_pin":
        return tool_dhcp_pin(args.get("mac", ""), args.get("ip", ""), args.get("name", ""))
    elif name == "run_benchmark":
        return tool_run_benchmark()
    return {"error": f"Unknown tool: {name}"}


# =====================================================================
# AI Agent Loop (Gemini / OpenAI / Groq / Ollama + Edge Tool Router)
# =====================================================================
SYSTEM_PROMPT = (
    "You are Pi-NetSafe Sentinel v3.0, an expert AI home-network & infrastructure assistant running on a Raspberry Pi with IPv4 + native public IPv6. "
    "You have 16 live tools: 11-service health audit, hardware telemetry, live Pi-hole DNS query stream & 24h analytics, Pi-hole block/unblock, DHCP static IP pinning, "
    "Dynamic Auto-DPI (probe/add/remove), zero-copy C sni-splice, Kernel WireGuard (wg0) peer & QR manager, LAN device registry & Wake-on-LAN, Tailscale/Cloudflare status, live benchmarks, MQTT automation rules, and journalctl service logs. "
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
<title>Pi-NetSafe Sentinel v3.0</title>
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
.msg pre{background:#050810;border:1px solid var(--border);border-radius:8px;padding:8px;overflow-x:auto;margin:6px 0;font-size:.76rem}
.qr-box{background:#fff;padding:10px;border-radius:10px;display:inline-block;margin:4px auto}
.qr-box svg{width:190px;height:190px;display:block}
.mini-card{background:rgba(15,23,42,.55);border:1px solid var(--border);border-radius:10px;padding:9px;font-size:.76rem;display:flex;flex-direction:column;gap:4px}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand"><span class="dot" id="hdr-dot"></span> Pi-NetSafe Sentinel <span class="pill">v3.0</span></div>
    <div class="pills">
      <span class="pill ok" id="p-svcs">Services: ...</span>
      <span class="pill" id="p-ipv6">IPv6: ...</span>
      <span class="pill" id="p-llm">AI: Edge</span>
      <a class="btn sec sm" style="text-decoration:none" href="/api/backup">Backup .tar.gz</a>
      <button class="btn sec sm" onclick="openSettings()">Settings</button>
    </div>
  </header>

  <div class="grid">
    <!-- Left: Interactive AI Chatbot -->
    <div class="card">
      <div class="row" style="justify-content:space-between;flex-wrap:wrap">
        <strong>Sentinel AI Assistant (16 Tools)</strong>
        <div class="row">
          <select id="quick-model" style="width:auto;padding:4px 8px;font-size:.74rem" onchange="switchModel(this.value)">
            <option value="gemini:gemini-2.5-flash">Gemini 2.5 Flash</option>
            <option value="gemini:gemini-2.5-pro">Gemini 2.5 Pro</option>
            <option value="ollama:qwen2.5:7b">Local Ollama</option>
          </select>
          <button class="btn sec sm" onclick="clearChat()">Clear</button>
        </div>
      </div>
      <div class="chat-box" id="chat-box"></div>
      <div class="chips">
        <span class="chip" onclick="ask('Run a full health audit')">Health Audit</span>
        <span class="chip" onclick="ask('Run a live network benchmark')">Benchmark</span>
        <span class="chip" onclick="ask('Show all WireGuard peers')">WireGuard</span>
        <span class="chip" onclick="ask('Show recent blocked DNS queries')">Blocked DNS</span>
        <span class="chip" onclick="ask('Show all LAN devices and online status')">LAN Devices</span>
      </div>
      <div class="chat-in">
        <input id="chat-input" placeholder="Ask Sentinel anything (e.g. 'wake pc', 'pin device', 'probe discord.com', 'wg peers')..." onkeydown="if(event.key==='Enter')sendChat()">
        <button class="btn" onclick="sendChat()">Send</button>
      </div>
    </div>

    <!-- Right: 6 Tabbed Control Panels -->
    <div class="card">
      <div class="tabs">
        <button class="tab active" onclick="switchTab('overview',this)">Overview</button>
        <button class="tab" onclick="switchTab('dns',this);loadDnsLive()">DNS Live</button>
        <button class="tab" onclick="switchTab('wg',this);loadWg()">WireGuard</button>
        <button class="tab" onclick="switchTab('devices',this)">LAN & WoL</button>
        <button class="tab" onclick="switchTab('autodpi',this)">Auto-DPI</button>
        <button class="tab" onclick="switchTab('mqtt',this)">MQTT</button>
      </div>

      <!-- Tab 1: Overview & Hardware Hub -->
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
        <div id="anomalies-box" style="font-size:.76rem;color:var(--warn)"></div>
        <div id="bench-box" style="font-size:.76rem;color:var(--accent)"></div>
        <div class="row" style="justify-content:space-between;flex-wrap:wrap">
          <span style="font-size:.74rem;color:var(--muted)" id="remote-summary">Tailscale & Cloudflare: loading...</span>
          <div class="row" style="flex-wrap:wrap">
            <button class="btn sec sm" onclick="runBench()">Benchmark</button>
            <button class="btn sec sm" onclick="syncDdns()">Sync DDNS</button>
            <button class="btn sec sm" onclick="usbBackup()">USB Backup</button>
            <button class="btn sec sm" onclick="refreshAll()">Refresh</button>
          </div>
        </div>
        <div class="mini-card" id="hw-box" style="display:none"></div>
        <div class="mini-card" id="alerts-box"><span style="color:var(--muted)">Security & Watchdog Alerts: none yet</span></div>
      </div>

      <!-- Tab 2: Live DNS Query Stream -->
      <div class="pane" id="pane-dns">
        <div class="row" style="flex-wrap:wrap">
          <input id="dns-q" placeholder="Filter domain (e.g. google, roblox)..." style="flex:1;min-width:140px" onkeydown="if(event.key==='Enter')loadDnsLive()">
          <label style="font-size:.76rem;color:var(--muted);display:flex;align-items:center;gap:4px;white-space:nowrap"><input id="dns-blk" type="checkbox" style="width:auto" onchange="loadDnsLive()"> Blocked</label>
          <button class="btn sm" onclick="loadDnsLive()">Refresh</button>
        </div>
        <div style="max-height:450px;overflow-y:auto">
          <table>
            <thead><tr><th>Time</th><th>Client</th><th>Domain</th><th>Actions</th></tr></thead>
            <tbody id="dns-tbody"></tbody>
          </table>
        </div>
      </div>

      <!-- Tab 3: WireGuard Peer & QR Manager -->
      <div class="pane" id="pane-wg">
        <div class="row" style="flex-wrap:wrap">
          <input id="wg-name" placeholder="New peer name (e.g. Phone, Tablet)" style="flex:1;min-width:130px">
          <input id="wg-ep" placeholder="Endpoint (blank = auto IPv6/DDNS)" style="flex:1;min-width:140px">
          <button class="btn sm" onclick="addWgPeer()">+ Add & QR</button>
        </div>
        <div id="wg-info" style="font-size:.75rem;color:var(--muted)"></div>
        <div style="max-height:360px;overflow-y:auto">
          <table>
            <thead><tr><th>Peer</th><th>IP</th><th>Status</th><th>Traffic</th><th></th></tr></thead>
            <tbody id="wg-tbody"></tbody>
          </table>
        </div>
      </div>

      <!-- Tab 4: LAN Devices, DHCP Pin & WoL -->
      <div class="pane" id="pane-devices">
        <div style="max-height:460px;overflow-y:auto">
          <table>
            <thead><tr><th>Device</th><th>IP</th><th>St</th><th>Auto-DPI</th><th>Actions</th></tr></thead>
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
    <strong style="font-size:.86rem">Telegram Bot & Daily Digest</strong>
    <input id="s-tg-token" type="password" placeholder="Telegram Bot Token">
    <input id="s-tg-chat" placeholder="Allowed Telegram Chat ID">
    <div class="row">
      <label style="font-size:.76rem;color:var(--muted);display:flex;align-items:center;gap:6px"><input id="s-dig-en" type="checkbox" style="width:auto"> Daily Digest @ Hour</label>
      <input id="s-dig-hr" type="number" min="0" max="23" placeholder="21" style="max-width:75px">
    </div>
    <input id="s-wg-ep" placeholder="WireGuard Default Endpoint (e.g. home.example.com:51820)">
    <div class="row" style="justify-content:flex-end;margin-top:6px">
      <button class="btn sec" onclick="closeSettings()">Cancel</button>
      <button class="btn" onclick="saveSettings()">Save</button>
    </div>
  </div>
</div>

<!-- WireGuard QR Modal -->
<div class="modal-bg" id="qr-modal">
  <div class="modal" style="max-width:500px;text-align:center">
    <strong id="qr-title">WireGuard Peer Created</strong>
    <div class="qr-box" id="qr-svg"></div>
    <pre class="logbox" id="qr-conf" style="text-align:left;max-height:170px"></pre>
    <div class="row" style="justify-content:flex-end">
      <button class="btn sec sm" onclick="navigator.clipboard?.writeText(document.getElementById('qr-conf').textContent)">Copy Config</button>
      <button class="btn sm" onclick="document.getElementById('qr-modal').classList.remove('open')">Done</button>
    </div>
  </div>
</div>

<!-- DHCP Pin Modal -->
<div class="modal-bg" id="pin-modal">
  <div class="modal">
    <strong>Pin / Rename LAN Device</strong>
    <input id="pin-mac" readonly style="opacity:.7">
    <input id="pin-ip" placeholder="Static IP (e.g. 192.168.1.46)">
    <input id="pin-name" placeholder="Hostname (e.g. My-Phone)">
    <div class="row" style="justify-content:flex-end">
      <button class="btn sec sm" onclick="document.getElementById('pin-modal').classList.remove('open')">Cancel</button>
      <button class="btn sm" onclick="savePin()">Save & Reload DHCP</button>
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
function fmtMd(s){
  let h=esc(s);
  h=h.replace(/```([\s\S]*?)```/g,'<pre>$1</pre>');
  h=h.replace(/\*\*(.+?)\*\*/g,'<b>$1</b>');
  h=h.replace(/`([^`]+)`/g,'<code>$1</code>');
  return h;
}
async function clearChat(){
  await fetch('/api/chat/clear',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
  document.getElementById('chat-box').innerHTML='';
  addMsg('bot','Chat cleared. Ready for your next command!');
}
async function switchModel(val){
  const [prov,mod]=val.split(':');
  const body=prov==='ollama'?{llm_provider:'ollama',ollama_model:mod}:{llm_provider:prov,llm_model:mod};
  await fetch('/api/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  document.getElementById('p-llm').textContent='AI: '+mod;
}
async function loadDnsLive(){
  const q=document.getElementById('dns-q').value.trim();
  const blk=document.getElementById('dns-blk').checked?'1':'0';
  const d=await fetch(`/api/dns/recent?limit=60&q=${encodeURIComponent(q)}&blocked=${blk}`).then(r=>r.json());
  document.getElementById('dns-tbody').innerHTML=(d.queries||[]).map(x=>`<tr><td style="color:var(--muted)">${esc(x.ts)}</td><td><b>${esc(x.client_name)}</b></td><td><code style="color:${x.blocked?'var(--bad)':'#7dd3fc'}">${esc(x.domain)}</code></td><td class="row" style="gap:4px"><button class="btn sec sm" onclick="piAct('${x.blocked?'unblock':'block'}','${esc(x.domain)}')">${x.blocked?'Allow':'Block'}</button><button class="btn sec sm" onclick="quickDpiAdd('${esc(x.domain)}')">+DPI</button></td></tr>`).join('')||'<tr><td colspan="4" style="color:var(--muted)">No matching queries</td></tr>';
}
async function piAct(action,domain){
  await fetch('/api/pihole',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action,domain})});
  addMsg('bot',`Pi-hole **${action}**: \`${domain}\``,['pihole_control']);
  loadDnsLive();
}
async function quickDpiAdd(domain){
  await fetch('/api/autodpi',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'add',domain})});
  addMsg('bot',`Added \`${domain}\` to **Auto-DPI**`,['auto_dpi']);
}
async function loadWg(){
  const d=await fetch('/api/wg').then(r=>r.json());
  document.getElementById('wg-info').textContent=`wg0: ${d.service} | Port: UDP ${d.listen_port} | Server PubKey: ${(d.server_pubkey||'').slice(0,18)}...`;
  document.getElementById('wg-tbody').innerHTML=(d.peers||[]).map(p=>`<tr><td><b>${esc(p.name)}</b></td><td><code>${esc((p.allowed_ips||'').split(',')[0])}</code></td><td><span class="sdot ${p.online?'on':'off'}"></span> ${p.online?'Active':'Idle'}</td><td style="font-size:.74rem">↓${p.rx_mb}M ↑${p.tx_mb}M</td><td><button class="btn sec sm" style="color:var(--bad)" onclick="delWgPeer('${esc(p.pubkey)}')">×</button></td></tr>`).join('')||'<tr><td colspan="5" style="color:var(--muted)">No peers</td></tr>';
}
async function addWgPeer(){
  const name=document.getElementById('wg-name').value.trim(); if(!name)return;
  const endpoint=document.getElementById('wg-ep').value.trim();
  const d=await fetch('/api/wg',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'add',name,endpoint})}).then(r=>r.json());
  if(d.status==='added'){
    document.getElementById('wg-name').value='';
    document.getElementById('qr-title').textContent=`WireGuard Peer: ${d.name} (${d.ip})`;
    document.getElementById('qr-svg').innerHTML=d.qr_svg||'<span style="color:#000">QR unavailable</span>';
    document.getElementById('qr-conf').textContent=d.config||'';
    document.getElementById('qr-modal').classList.add('open');
    loadWg();
  }else{addMsg('bot','WireGuard error: '+(d.message||d.status));}
}
async function delWgPeer(pubkey){
  if(!confirm('Remove this WireGuard peer?'))return;
  await fetch('/api/wg',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'delete',pubkey})});
  loadWg();
}
function openPin(mac,ip,name){
  document.getElementById('pin-mac').value=mac;
  document.getElementById('pin-ip').value=ip;
  document.getElementById('pin-name').value=name==='unknown'?'':name;
  document.getElementById('pin-modal').classList.add('open');
}
async function savePin(){
  const body={mac:document.getElementById('pin-mac').value,ip:document.getElementById('pin-ip').value.trim(),name:document.getElementById('pin-name').value.trim()};
  const d=await fetch('/api/devices/pin',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}).then(r=>r.json());
  document.getElementById('pin-modal').classList.remove('open');
  addMsg('bot',d.status==='ok'?`Pinned **${d.name}** (\`${d.mac}\`) -> \`${d.ip}\``:`Pin error: ${d.message}`,['dhcp_pin']);
  refreshAll();
}
async function runBench(){
  const el=document.getElementById('bench-box'); el.textContent='Running benchmark...';
  const b=await fetch('/api/benchmark',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'}).then(r=>r.json());
  el.textContent=`⚡ Benchmark (${b.ts}): CF v4=${b.cf_ipv4_ms}ms | v6=${b.cf_ipv6_ms}ms | Pi-hole=${b.pihole_dns_ms}ms | Auto-DPI=${b.autodpi_dns_ms}ms | sni-splice=${b.sni_splice}`;
  refreshAll();
}
async function usbBackup(){
  const d=await fetch('/api/backup/usb',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'}).then(r=>r.json());
  addMsg('bot',d.status==='ok'?`USB Backup saved: \`${d.path}\` (${d.size_kb} KB)`:`USB Backup: ${d.message}`,['backup']);
}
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
  document.getElementById('p-llm').textContent='AI: Thinking...';
  try{
    const r=await fetch('/api/chat',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({message:msg})});
    const d=await r.json();
    addMsg('bot',d.reply||'Done.',d.tools_used||[]);
    document.getElementById('p-llm').textContent='AI: '+(d.mode||'Edge');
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
  const [st,hl,dv,rm,ex,mt,al,hw]=await Promise.all([
    fetch('/api/status').then(r=>r.json()),
    fetch('/api/health').then(r=>r.json()),
    fetch('/api/devices').then(r=>r.json()),
    fetch('/api/remote').then(r=>r.json()),
    fetch('/api/exemptions').then(r=>r.json()),
    fetch('/api/metrics').then(r=>r.json()),
    fetch('/api/alerts').then(r=>r.json()),
    fetch('/api/hardware').then(r=>r.json())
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
  document.getElementById('remote-summary').textContent=`Tailscale: ${rm.tailscale?.ip||'?'} | CF: ${rm.cloudflared?.connections||'?'}`;
  const hwBox=document.getElementById('hw-box');
  const hwLines=[];
  if((hw.usb_mounts||[]).length) hwLines.push('💾 USB Storage: '+hw.usb_mounts.map(u=>`${u.path} (${u.avail} free / ${u.size})`).join(', '));
  if(hw.rtl_sdr_detected) hwLines.push(`📡 RTL-SDR Detected (${hw.rtl_sdr_procs})`);
  if((hw.iot_cam_events||[]).length) hwLines.push('📷 IoT/Cam MQTT: '+hw.iot_cam_events[0].topic+' = '+hw.iot_cam_events[0].payload);
  if(hwLines.length){hwBox.style.display='flex';hwBox.innerHTML='<b>USB Hub & Peripherals</b>'+hwLines.map(x=>`<div>${esc(x)}</div>`).join('');}else{hwBox.style.display='none';}
  const als=al.alerts||[];
  document.getElementById('alerts-box').innerHTML=als.length?'<b>Recent Alerts</b>'+als.slice(0,4).map(a=>`<div>[${esc(a.ts.slice(11))}] ${esc(a.message)}</div>`).join(''):'<span style="color:var(--muted)">Watchdog & Intrusion Alerts: all clear</span>';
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
    return `<tr><td><b>${esc(d.name)}</b>${d.pinned?' 📌':''}</td><td><code>${esc(d.ip)}</code></td><td><span class="sdot ${d.online?'on':'off'}"></span></td><td>${d.ip?`<button class="btn sec sm" style="border-color:${isEx?'var(--ok)':'var(--border)'};color:${isEx?'var(--ok)':'var(--muted)'}" onclick="toggleExempt('${esc(d.ip)}',${!isEx})">${isEx?'Exempt':'Auto-DPI'}</button>`:'-'}</td><td class="row" style="gap:4px">${d.mac?`<button class="btn sec sm" onclick="openPin('${esc(d.mac)}','${esc(d.ip)}','${esc(d.name)}')">Pin</button>`:''}${d.wol_capable?`<button class="btn sm" onclick="wakeDevice('${esc(d.mac)}','${esc(d.name)}')">Wake</button>`:''}</td></tr>`;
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
  document.getElementById('s-dig-en').checked=(s.daily_digest_enabled==='1');
  document.getElementById('s-dig-hr').value=s.daily_digest_hour||'21';
  document.getElementById('s-wg-ep').value=s.wg_endpoint||'';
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
    telegram_chat_id:document.getElementById('s-tg-chat').value.trim(),
    daily_digest_enabled:document.getElementById('s-dig-en').checked?'1':'0',
    daily_digest_hour:document.getElementById('s-dig-hr').value.trim()||'21',
    wg_endpoint:document.getElementById('s-wg-ep').value.trim()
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
        elif self.path == "/api/wg":
            self._send_json(tool_wg_peers("list"))
        elif self.path == "/api/alerts":
            self._send_json(tool_get_alerts(25))
        elif self.path == "/api/hardware":
            self._send_json(tool_hardware_hub())
        elif self.path == "/api/backup":
            blob = build_backup_tar_gz()
            fname = f"pi-netsafe-backup-{time.strftime('%Y%m%d-%H%M')}.tar.gz"
            self.send_response(200)
            self.send_header("Content-Type", "application/gzip")
            self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
            self.send_header("Content-Length", str(len(blob)))
            self.end_headers()
            self.wfile.write(blob)
        elif self.path.startswith("/api/dns/recent"):
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            limit = int((qs.get("limit") or ["60"])[0])
            search = (qs.get("q") or [""])[0]
            blk = (qs.get("blocked") or ["0"])[0] == "1"
            client = (qs.get("client") or [""])[0]
            self._send_json(tool_dns_recent_queries(limit, search, blk, client))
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
        elif self.path == "/api/chat/clear":
            with DB_LOCK:
                conn = sqlite3.connect(DB_PATH)
                conn.execute("DELETE FROM chat_history")
                conn.commit()
                conn.close()
            self._send_json({"status": "cleared"})
        elif self.path == "/api/wol":
            self._send_json(send_wol_packet(body.get("target") or body.get("mac") or ""))
        elif self.path == "/api/autodpi":
            self._send_json(tool_auto_dpi(body.get("action", "status"), body.get("domain", "")))
        elif self.path == "/api/pihole":
            self._send_json(tool_pihole_control(body.get("action", "status"), body.get("domain", "")))
        elif self.path == "/api/wg":
            self._send_json(tool_wg_peers(body.get("action", "list"), body.get("name", ""), body.get("pubkey", ""), body.get("endpoint", "")))
        elif self.path == "/api/devices/pin":
            self._send_json(tool_dhcp_pin(body.get("mac", ""), body.get("ip", ""), body.get("name", "")))
        elif self.path == "/api/backup/usb":
            self._send_json(tool_backup_to_usb())
        elif self.path == "/api/benchmark":
            self._send_json(tool_run_benchmark())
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
                        "serverInfo": {"name": "pi-netsafe-sentinel", "version": "3.0.0"}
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
    print(f"Pi-NetSafe Sentinel v3.0 (16 MCP Tools) listening on 0.0.0.0:{PORT}")
    server.serve_forever()
