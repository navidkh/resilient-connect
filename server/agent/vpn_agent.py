#!/usr/bin/env python3
"""vpn-agent: on-server diagnostics endpoint, health checks, alerts and reporting.

Standard library only (runs on stock Ubuntu 24.04 python3).

Subcommands
  serve    - diagnostic web endpoint, reachable ONLY through the VPN tunnel
  check    - run health checks, write status.json, send alerts on state changes
  report   - send the daily summary
  export   - print status + activity + field reports as JSON (used by vpnctl)
  probe    - run a single REALITY probe (debugging)

Privacy: no destinations, URLs or DNS queries are ever recorded. Client IP addresses
are used transiently (ASN lookup) and never stored.
"""
from __future__ import annotations

import argparse
import datetime as dt
import html
import ipaddress
import json
import os
import re
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

VERSION = "1.0.0"
CONFIG = Path(os.environ.get("VPN_AGENT_CONFIG", "/etc/vpn-agent/agent.json"))
STATE_DIR = Path(os.environ.get("VPN_AGENT_STATE", "/var/lib/vpn-agent"))
XRAY_BIN = os.environ.get("XRAY_BIN", "/usr/local/bin/xray")
AWG_BIN = os.environ.get("AWG_BIN", "awg")
PAGE = Path(__file__).with_name("diag_page.html")
MAX_UP = 30 * 1024 * 1024
MAX_DOWN = 30 * 1024 * 1024
MAX_REPORT = 32 * 1024
_CHUNK = os.urandom(64 * 1024)


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def load_config() -> dict:
    return json.loads(CONFIG.read_text())


class LiveConfig:
    """Config that reloads itself when agent.json changes (revocations apply without restart)."""

    def __init__(self):
        self._mtime = 0.0
        self._cfg: dict = {}
        self._lock = threading.Lock()

    def get(self) -> dict:
        with self._lock:
            try:
                m = CONFIG.stat().st_mtime
                if m != self._mtime:
                    self._cfg, self._mtime = load_config(), m
            except (OSError, ValueError) as e:
                print(f"config reload failed, keeping previous: {e}", file=sys.stderr)
            return self._cfg


LIVE = LiveConfig()


# =============================================================== storage
def db() -> sqlite3.Connection:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(STATE_DIR / "agent.db", timeout=10)
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript("""
    CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY, received_at TEXT, server TEXT,
        user TEXT, transport TEXT, data TEXT);
    CREATE TABLE IF NOT EXISTS checks(id INTEGER PRIMARY KEY, at TEXT, overall TEXT, data TEXT);
    CREATE TABLE IF NOT EXISTS activity(user TEXT, protocol TEXT, last_seen TEXT, bytes_total INTEGER,
        last_counter INTEGER, PRIMARY KEY(user, protocol));
    CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
    -- usage: per person only DAILY byte totals (local day); totals/protocols hourly. No destinations, no IPs.
    CREATE TABLE IF NOT EXISTS usage_user_day(day TEXT, user TEXT, up INTEGER, down INTEGER, PRIMARY KEY(day, user));
    CREATE TABLE IF NOT EXISTS usage_hour(hour TEXT, kind TEXT, key TEXT, up INTEGER, down INTEGER,
        PRIMARY KEY(hour, kind, key));
    CREATE TABLE IF NOT EXISTS sys5(ts TEXT PRIMARY KEY, cpu REAL, mem REAL, load REAL, rx REAL, tx REAL);
    """)
    return con


def kv_get(con, k, default=None):
    r = con.execute("SELECT v FROM kv WHERE k=?", (k,)).fetchone()
    return json.loads(r[0]) if r else default


def kv_set(con, k, v):
    con.execute("INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)", (k, json.dumps(v)))
    con.commit()


# =============================================================== alerts
def send_alert(cfg: dict, text: str) -> bool:
    a = cfg.get("alerts", {})
    backend = a.get("backend", "none")
    text = f"[{cfg.get('server')}] {text}"
    try:
        if backend == "telegram" and a.get("telegram_bot_token"):
            body = urllib.parse.urlencode({"chat_id": a["telegram_chat_id"], "text": text,
                                           "disable_web_page_preview": "true"}).encode()
            urllib.request.urlopen(f"https://api.telegram.org/bot{a['telegram_bot_token']}/sendMessage",
                                   data=body, timeout=15)
        elif backend == "ntfy" and a.get("ntfy_url"):
            urllib.request.urlopen(urllib.request.Request(a["ntfy_url"], data=text.encode(), method="POST"),
                                   timeout=15)
        elif backend == "webhook" and a.get("webhook_url"):
            req = urllib.request.Request(a["webhook_url"], data=json.dumps({"text": text}).encode(),
                                         headers={"Content-Type": "application/json"}, method="POST")
            urllib.request.urlopen(req, timeout=15)
        else:
            print("ALERT (no backend configured):", text, file=sys.stderr)
            return False
        return True
    except Exception as e:  # alerts must never crash checks
        print(f"alert delivery failed: {e}", file=sys.stderr)
        return False


# =============================================================== ASN lookup (transient IP use)
def asn_for_ip(ip: str) -> dict | None:
    """Team Cymru DNS lookup. Returns {asn, name, cc}; the IP itself is never stored."""
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback:
            return None
        if addr.version != 4:
            return None
        rev = ".".join(reversed(ip.split(".")))
        out = subprocess.run(["dig", "+short", "TXT", f"{rev}.origin.asn.cymru.com"],
                             capture_output=True, text=True, timeout=6).stdout.strip().strip('"')
        if not out:
            return None
        asn = out.split("|")[0].strip().split()[0]
        cc = out.split("|")[2].strip() if out.count("|") >= 2 else ""
        name_out = subprocess.run(["dig", "+short", "TXT", f"AS{asn}.asn.cymru.com"],
                                  capture_output=True, text=True, timeout=6).stdout.strip().strip('"')
        name = name_out.split("|")[-1].strip() if name_out else ""
        return {"asn": int(asn), "name": name, "cc": cc}
    except Exception:
        return None


def public_ips(ips: list[str]) -> list[str]:
    """Drop placeholders Xray reports (e.g. 0.0.0.0 for fallback/socket paths), private and loopback."""
    out = []
    for ip in ips:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a.is_unspecified or a.is_private or a.is_loopback or a.is_link_local or a.is_reserved:
            continue
        if ip not in out:
            out.append(ip)
    return out


def network_for_ips(ips: list[str], lookup=None) -> dict | None:
    """Operator for the user's current connection(s). One ASN -> that ASN; several -> flagged."""
    lookup = lookup or asn_for_ip
    nets = [n for n in (lookup(ip) for ip in ips[:4]) if n]
    nets = [n for n in nets if n["asn"] != 13335] or nets  # Cloudflare = CDN route, not the phone's operator
    if not nets:
        return None
    asns = {n["asn"] for n in nets}
    if len(asns) == 1:
        return nets[0]
    return {"asn": None, "name": "multiple: " + ", ".join(f"AS{n['asn']} {n['name']}" for n in nets),
            "cc": ",".join(sorted({n['cc'] for n in nets}))}


def xray_online_ips(cfg: dict, user: str) -> list[str]:
    try:
        out = subprocess.run([XRAY_BIN, "api", "statsonlineiplist", f"--server={cfg['xray_api']}",
                              "-email", user], capture_output=True, text=True, timeout=5).stdout
        data = json.loads(out or "{}")
        ips = data.get("ips") or {}
        return list(ips.keys()) if isinstance(ips, dict) else [i.get("ip") for i in ips if i.get("ip")]
    except Exception:
        return []


def awg_endpoint_for(cfg: dict, tunnel_ip: str) -> str | None:
    try:
        out = subprocess.run([AWG_BIN, "show", cfg["awg_interface"], "dump"], capture_output=True,
                             text=True, timeout=5).stdout.splitlines()[1:]
        for line in out:
            f = line.split("\t")
            if len(f) >= 4 and f[3].split("/")[0] == tunnel_ip and f[2] not in ("(none)", ""):
                return f[2].rsplit(":", 1)[0].strip("[]")
    except Exception:
        pass
    return None


# =============================================================== diagnostic HTTP endpoint
_rate: dict[str, list[float]] = {}
_rate_lock = threading.Lock()


def rate_ok(key: str, limit: int, window: float) -> bool:
    t = time.time()
    with _rate_lock:
        hist = [x for x in _rate.get(key, []) if t - x < window]
        if len(hist) >= limit:
            _rate[key] = hist
            return False
        hist.append(t)
        _rate[key] = hist
        return True


def _num(v, lo=0.0, hi=1e7):
    try:
        f = float(v)
        return max(lo, min(hi, f)) if f == f else None
    except (TypeError, ValueError):
        return None


def sanitize_report(raw: dict) -> dict:
    """Whitelist report fields; everything else is dropped."""
    out: dict = {}
    lat = raw.get("latency") or {}
    out["latency_ms"] = {k: _num(lat.get(k), 0, 60000) for k in ("median", "p95", "min", "max", "jitter")}
    out["latency_ms"]["samples"] = int(_num(lat.get("samples"), 0, 1000) or 0)
    out["latency_ms"]["failures"] = int(_num(lat.get("failures"), 0, 1000) or 0)
    out["download_mbps"] = _num(raw.get("download_mbps"), 0, 10000)
    out["upload_mbps"] = _num(raw.get("upload_mbps"), 0, 10000)
    out["download_bytes"] = int(_num(raw.get("download_bytes"), 0, 1e9) or 0)
    out["upload_bytes"] = int(_num(raw.get("upload_bytes"), 0, 1e9) or 0)
    stab = raw.get("stability") or {}
    out["stability"] = {k: _num(stab.get(k), 0, 1e6) for k in
                        ("duration_s", "attempts", "ok", "loss_pct", "p95_ms", "max_gap_ms")}
    nt = str(raw.get("network_type_user", "unknown"))
    out["network_type_user"] = nt if nt in ("cellular", "wifi", "unknown") else "unknown"
    cl = raw.get("client") or {}
    out["client"] = {
        "user_agent": str(cl.get("ua", ""))[:300],
        "os": str(cl.get("os", ""))[:60],
        "browser": str(cl.get("browser", ""))[:60],
        "timezone": str(cl.get("tz", ""))[:60],
        "language": str(cl.get("lang", ""))[:20],
    }
    for k in ("started_at", "finished_at"):
        v = str(raw.get(k, ""))[:40]
        out[k] = v if re.match(r"^[0-9T:\.\-+Z]*$", v) else ""
    out["errors"] = [str(e)[:200] for e in (raw.get("errors") or [])[:10]]
    out["page_version"] = str(raw.get("page_version", ""))[:20]
    out["verdict"] = verdict(out)
    return out


def verdict(r: dict) -> str:
    lat = r["latency_ms"].get("median")
    loss = r["stability"].get("loss_pct")
    dl = r.get("download_mbps")
    if lat is None or r["latency_ms"]["samples"] == 0:
        return "FAILED"
    if (loss or 0) > 20 or (dl is not None and dl < 0.3):
        return "POOR"
    if (loss or 0) > 5 or lat > 600 or (dl is not None and dl < 2):
        return "FAIR"
    return "GOOD"


class DiagHandler(BaseHTTPRequestHandler):
    server_version = "nginx"  # do not advertise software
    sys_version = ""
    transport = "unknown"

    @property
    def cfg(self) -> dict:
        return LIVE.get()

    def log_message(self, fmt, *args):  # no request logging (privacy)
        pass

    def _send(self, code, body: bytes, ctype="text/html; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'unsafe-inline' 'self'; style-src 'unsafe-inline'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _user_for_token(self, token: str) -> str | None:
        return self.cfg.get("tokens", {}).get(token)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        if path == "/healthz":
            return self._send(200, f"ok {self.cfg.get('server')} {self.transport}\n".encode(), "text/plain")
        if path == "/api/ping":
            return self._send(200, b"1", "text/plain")
        if path == "/api/down":
            n = int(_num(qs.get("bytes", ["1048576"])[0], 1, MAX_DOWN) or 1)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(n))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            sent = 0
            try:
                while sent < n:
                    chunk = _CHUNK[: min(len(_CHUNK), n - sent)]
                    self.wfile.write(chunk)
                    sent += len(chunk)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        m = re.match(r"^/t/([A-Za-z0-9_\-]{8,64})$", path)
        if m:
            user = self._user_for_token(m.group(1))
            if not user:
                return self._send(404, _simple_page("این لینک معتبر نیست.", "This link is not valid."))
            page = PAGE.read_text(encoding="utf-8")
            page = page.replace("__TOKEN__", m.group(1)).replace("__SERVER__", html.escape(self.cfg["server"]))
            page = page.replace("__TRANSPORT__", self.transport)
            return self._send(200, page.encode())
        if path == "/":
            return self._send(200, _simple_page("وصل هستید ✅ برای تست کامل از لینک شخصی خود استفاده کنید.",
                                                "Connected. Use your personal test link for a full test."))
        return self._send(404, b"not found", "text/plain")

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        if path == "/api/up":
            if length > MAX_UP:
                return self._send(413, b"too large", "text/plain")
            remaining = length
            while remaining > 0:
                chunk = self.rfile.read(min(65536, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
            return self._send(200, b'{"ok":true}', "application/json")
        m = re.match(r"^/api/report/([A-Za-z0-9_\-]{8,64})$", path)
        if m:
            user = self._user_for_token(m.group(1))
            if not user:
                return self._send(404, b'{"ok":false}', "application/json")
            if length > MAX_REPORT or not rate_ok("rep:" + user, 30, 3600):
                return self._send(429, b'{"ok":false}', "application/json")
            try:
                raw = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                return self._send(400, b'{"ok":false}', "application/json")
            rep = sanitize_report(raw)
            rep.update(received_at=utcnow(), server=self.cfg["server"], transport=self.transport, user=user,
                       measured_from="client-device-through-tunnel")
            # identity cross-check and network operator (ASN) - IP used transiently only
            client_ip = None
            if self.transport == "awg":
                src = self.client_address[0]
                rep["tunnel_identity_match"] = self.cfg.get("awg_ips", {}).get(src) == user
                client_ip = awg_endpoint_for(self.cfg, src)
            else:
                ips = public_ips(xray_online_ips(self.cfg, user))
                rep["concurrent_client_ips"] = len(ips)
            if self.transport == "awg":
                ips = public_ips([client_ip] if client_ip else [])
            if self.transport == "cdn-xhttp":
                ips = []  # the server only sees Cloudflare; the phone's operator is not visible
                rep["note"] = "via CDN: operator not visible to the server"
            rep["client_network"] = network_for_ips(ips) if self.cfg.get("asn_lookup") else None
            con = db()
            con.execute("INSERT INTO reports(received_at, server, user, transport, data) VALUES(?,?,?,?,?)",
                        (rep["received_at"], rep["server"], user, self.transport, json.dumps(rep)))
            con.commit()
            net = rep["client_network"] or {}
            send_alert(self.cfg, (
                f"Field test from '{user}' via {self.transport}: {rep['verdict']} | "
                f"latency {rep['latency_ms'].get('median')} ms, down {rep['download_mbps']} Mbit/s, "
                f"up {rep['upload_mbps']} Mbit/s, loss {rep['stability'].get('loss_pct')}% | "
                f"network: {net.get('name') or 'unknown'} (AS{net.get('asn', '?')}, {net.get('cc', '?')}) "
                f"user-said={rep['network_type_user']} | {rep['client']['os']}"))
            return self._send(200, json.dumps({"ok": True, "verdict": rep["verdict"]}).encode(),
                              "application/json")
        return self._send(404, b"not found", "text/plain")


def _simple_page(fa: str, en: str) -> bytes:
    return (f'<!doctype html><html lang="fa" dir="rtl"><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<body style="font-family:system-ui;font-size:22px;padding:24px;text-align:center">'
            f'<p>{html.escape(fa)}</p><p dir="ltr" style="color:#777;font-size:14px">{html.escape(en)}</p>'
            f'</body></html>').encode()


# =============================================================== device limits
CF_V4 = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 "
    "190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 "
    "104.24.0.0/14 172.64.0.0/13 131.0.72.0/22").split()]
LIMIT_INTERVAL = float(os.environ.get("VPN_AGENT_LIMIT_INTERVAL", "15"))
GRACE_S = float(os.environ.get("VPN_AGENT_LIMIT_GRACE", "120"))   # a device keeps its slot this long after leaving
BLOCK_S = 600                                                      # an extra device is re-evaluated after this


def is_cloudflare(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return any(a in n for n in CF_V4)
    except ValueError:
        return False


class DeviceLimiter:
    """Max simultaneous devices per user, counted as distinct client IPs on the direct (REALITY) routes.

    First come, first served: devices already connected keep their slot; an extra device is refused
    (user-specific Xray routing rule, so nobody else behind the same IP is affected). Slots free up
    GRACE_S after a device disconnects. Only counts are persisted; IP addresses stay in memory.
    Not covered: the CDN route (the server only sees Cloudflare) and AmneziaWG (one key = one device
    at a time by design)."""

    def __init__(self, run=None):
        self.allowed: dict[str, list[str]] = {}
        self.blocked: dict[str, dict[str, float]] = {}
        self.last_seen: dict[tuple[str, str], float] = {}
        self.applied: dict[str, frozenset] = {}
        self.run = run or self._xray_rules

    def _xray_rules(self, cfg: dict, user: str, ips: frozenset) -> None:
        tag = f"limit-{user}"
        subprocess.run([XRAY_BIN, "api", "rmrules", f"--server={cfg['xray_api']}", tag],
                       capture_output=True, timeout=5)
        if ips:
            rule = {"routing": {"rules": [{"ruleTag": tag, "user": [user], "source": sorted(ips),
                                           "outboundTag": "block"}]}}
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
                json.dump(rule, f)
            try:
                r = subprocess.run([XRAY_BIN, "api", "adrules", f"--server={cfg['xray_api']}", "-append", f.name],
                                   capture_output=True, text=True, timeout=5)
                if r.returncode != 0:
                    raise RuntimeError(r.stderr.strip()[:200])
            finally:
                os.unlink(f.name)

    def cycle(self, cfg: dict, online: dict[str, list[str]] | None = None, now: float | None = None) -> dict:
        now = now or time.time()
        limits = {u: int(n) for u, n in (cfg.get("device_limits") or {}).items() if int(n) > 0}
        summary = {}
        for user in set(self.applied) - set(limits):  # limit removed or user revoked
            self._apply(cfg, user, frozenset())
            self.allowed.pop(user, None)
            self.blocked.pop(user, None)
        for user, n in limits.items():
            raw = online.get(user, []) if online is not None else xray_online_ips(cfg, user)
            ips = [ip for ip in public_ips(raw) if not is_cloudflare(ip)]
            for ip in ips:
                self.last_seen[(user, ip)] = now
            allowed = [ip for ip in self.allowed.get(user, []) if now - self.last_seen.get((user, ip), 0) < GRACE_S]
            blocked = {ip: t for ip, t in self.blocked.get(user, {}).items() if t > now}
            # a freed slot goes to a waiting (blocked) device first
            for ip in sorted(blocked, key=blocked.get):
                if len(allowed) >= n:
                    break
                allowed.append(ip)
                del blocked[ip]
            newly = []
            for ip in ips:
                if ip in allowed:
                    continue
                if ip in blocked:
                    blocked[ip] = now + BLOCK_S  # still trying: keep it out
                elif len(allowed) < n:
                    allowed.append(ip)
                else:
                    blocked[ip] = now + BLOCK_S
                    newly.append(ip)
            self.allowed[user], self.blocked[user] = allowed, blocked
            self._apply(cfg, user, frozenset(blocked))
            if newly:
                send_alert(cfg, f"Device limit: '{user}' tried {len(allowed) + len(blocked)} devices at once "
                                f"(limit {n}); {len(newly)} extra device(s) refused.")
            summary[user] = {"limit": n, "connected": len([ip for ip in allowed if ip in ips]),
                             "refused": len(blocked)}
        for k in [k for k, t in self.last_seen.items() if now - t > 3600]:
            del self.last_seen[k]
        try:
            tmp = STATE_DIR / "devices.json.tmp"
            tmp.write_text(json.dumps({"at": utcnow(), "users": summary}))
            os.replace(tmp, STATE_DIR / "devices.json")
        except OSError:
            pass
        return summary

    def _apply(self, cfg: dict, user: str, ips: frozenset) -> None:
        # re-applied every cycle while something is blocked: Xray forgets API-added rules when it restarts
        if not ips and user not in self.applied:
            return
        try:
            self.run(cfg, user, ips)
            self.applied[user] = ips
            if not ips:
                self.applied.pop(user, None)
        except Exception as e:
            print(f"device limit apply failed for {user}: {e}", file=sys.stderr)


# =============================================================== usage meter
METER_INTERVAL = int(os.environ.get("VPN_AGENT_METER_INTERVAL", "15"))
PROC = Path(os.environ.get("VPN_AGENT_PROC", "/proc"))


def _tz(cfg: dict):
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(cfg.get("timezone") or "UTC")
    except Exception:
        return dt.timezone.utc


def read_counters(cfg: dict) -> dict:
    """Cumulative byte counters right now: {"user": {name: [up, down]}, "proto": {tag: [up, down]}}.
    up = from the phone to the server (upload), down = to the phone."""
    out: dict = {"user": {}, "proto": {}}
    rc, txt = _run([XRAY_BIN, "api", "statsquery", f"--server={cfg.get('xray_api', '127.0.0.1:10085')}"], timeout=5)
    if rc == 0:
        try:
            for s in json.loads(txt).get("stat", []):
                p = s["name"].split(">>>")
                if len(p) != 4 or p[2] != "traffic":
                    continue
                v = int(s.get("value", 0))
                i = 0 if p[3] == "uplink" else 1
                if p[0] == "user" and p[1] != "probe":
                    out["user"].setdefault(p[1], [0, 0])[i] += v
                elif p[0] == "inbound" and p[1] not in ("api",):
                    out["proto"].setdefault(p[1], [0, 0])[i] += v
        except (ValueError, KeyError):
            pass
    rc, txt = _run([AWG_BIN, "show", cfg.get("awg_interface", "awg0"), "dump"], timeout=5)
    if rc == 0:
        awg = [0, 0]
        for line in txt.splitlines()[1:]:
            f = line.split("\t")
            if len(f) < 7:
                continue
            user = cfg.get("awg_ips", {}).get(f[3].split("/")[0])
            rx, tx = int(f[5] or 0), int(f[6] or 0)   # server view: rx = user's upload
            if user:
                u = out["user"].setdefault(user, [0, 0])
                u[0] += rx
                u[1] += tx
            awg[0] += rx
            awg[1] += tx
        out["proto"]["awg"] = awg
    return out


def _wan_iface() -> str | None:
    try:
        for line in (PROC / "net/route").read_text().splitlines()[1:]:
            f = line.split()
            if len(f) > 2 and f[1] == "00000000":
                return f[0]
    except OSError:
        pass
    return None


def read_system() -> dict:
    s: dict = {}
    try:
        cpu = [int(x) for x in (PROC / "stat").read_text().splitlines()[0].split()[1:]]
        s["cpu_total"], s["cpu_idle"] = sum(cpu[:8]), cpu[3] + (cpu[4] if len(cpu) > 4 else 0)
    except (OSError, ValueError, IndexError):
        pass
    try:
        la = (PROC / "loadavg").read_text().split()
        s["load"] = [float(la[0]), float(la[1]), float(la[2])]
    except (OSError, ValueError, IndexError):
        pass
    try:
        mi = {l.split(":")[0]: int(l.split()[1]) for l in (PROC / "meminfo").read_text().splitlines() if ":" in l}
        s["mem_total_mb"] = round(mi["MemTotal"] / 1024)
        s["mem_used_pct"] = round(100 * (1 - mi["MemAvailable"] / mi["MemTotal"]), 1)
    except (OSError, ValueError, KeyError, ZeroDivisionError):
        pass
    try:
        s["uptime_s"] = int(float((PROC / "uptime").read_text().split()[0]))
    except (OSError, ValueError):
        pass
    try:
        import shutil
        du = shutil.disk_usage("/")
        s["disk_used_pct"] = round(100 * du.used / du.total, 1)
    except OSError:
        pass
    iface = _wan_iface()
    if iface:
        try:
            for line in (PROC / "net/dev").read_text().splitlines()[2:]:
                name, _, rest = line.partition(":")
                if name.strip() == iface:
                    f = rest.split()
                    s["nic"] = [int(f[0]), int(f[8])]   # rx, tx bytes
        except (OSError, ValueError, IndexError):
            pass
    s["cpus"] = os.cpu_count() or 1
    return s


def _delta(now: int, before: int | None) -> int:
    if before is None:
        return 0
    return now - before if now >= before else now   # counter reset (xray restart / peer re-added)


class Meter:
    """Samples counters every METER_INTERVAL s. Cheap: one xray API call, one `awg show`, a few /proc reads."""

    def __init__(self):
        self.prev: dict | None = None
        self.prev_sys: dict | None = None
        self.prev_t = 0.0
        self.sys_acc: list = []

    def cycle(self, cfg: dict, con=None, now: float | None = None) -> dict:
        now = now or time.time()
        cur, sysn = read_counters(cfg), read_system()
        dtime = max(now - self.prev_t, 1e-6) if self.prev else None
        live: dict = {"at": utcnow(), "interval_s": round(dtime or 0), "user": {}, "proto": {}, "system": {}}
        con = con or db()
        tz = _tz(cfg)
        ts = dt.datetime.fromtimestamp(now, dt.timezone.utc)
        day, hour = ts.astimezone(tz).date().isoformat(), ts.strftime("%Y-%m-%dT%H")
        tot = [0, 0]
        if self.prev is not None:
            for kind in ("user", "proto"):
                for key, (u, d) in cur[kind].items():
                    pu, pd = self.prev[kind].get(key, (None, None))
                    du, dd = _delta(u, pu), _delta(d, pd)
                    if pu is None:      # first time seen since start: count from zero only if counter is fresh
                        du, dd = (u, d) if (u + d) < 50 * 1024 * 1024 else (0, 0)
                    live[kind][key] = {"up_bps": round(du * 8 / dtime), "down_bps": round(dd * 8 / dtime)}
                    if du or dd:
                        con.execute("INSERT INTO usage_hour VALUES(?,?,?,?,?) ON CONFLICT(hour,kind,key) DO UPDATE "
                                    "SET up=up+excluded.up, down=down+excluded.down", (hour, kind, key, du, dd))
                        if kind == "user":
                            tot[0] += du
                            tot[1] += dd
                            con.execute("INSERT INTO usage_user_day VALUES(?,?,?,?) ON CONFLICT(day,user) DO UPDATE "
                                        "SET up=up+excluded.up, down=down+excluded.down", (day, key, du, dd))
            if tot[0] or tot[1]:
                con.execute("INSERT INTO usage_hour VALUES(?,?,?,?,?) ON CONFLICT(hour,kind,key) DO UPDATE "
                            "SET up=up+excluded.up, down=down+excluded.down", (hour, "total", "all", *tot))
        live["total"] = {"up_bps": round(tot[0] * 8 / dtime) if dtime else 0,
                         "down_bps": round(tot[1] * 8 / dtime) if dtime else 0}
        # system load
        sy = live["system"]
        for k in ("load", "mem_total_mb", "mem_used_pct", "uptime_s", "disk_used_pct", "cpus"):
            if k in sysn:
                sy[k] = sysn[k]
        if self.prev_sys and "cpu_total" in sysn and "cpu_total" in self.prev_sys:
            dt_ = sysn["cpu_total"] - self.prev_sys["cpu_total"]
            di = sysn["cpu_idle"] - self.prev_sys["cpu_idle"]
            sy["cpu_pct"] = round(100 * (1 - di / dt_), 1) if dt_ > 0 else 0.0
        if self.prev_sys and "nic" in sysn and "nic" in self.prev_sys and dtime:
            sy["nic_rx_bps"] = round(_delta(sysn["nic"][0], self.prev_sys["nic"][0]) * 8 / dtime)
            sy["nic_tx_bps"] = round(_delta(sysn["nic"][1], self.prev_sys["nic"][1]) * 8 / dtime)
        if "cpu_pct" in sy:
            self.sys_acc.append((sy["cpu_pct"], sy.get("mem_used_pct", 0), (sy.get("load") or [0])[0],
                                 sy.get("nic_rx_bps", 0), sy.get("nic_tx_bps", 0)))
        slot = ts.replace(minute=ts.minute - ts.minute % 5, second=0, microsecond=0)
        if self.sys_acc and (not hasattr(self, "slot") or self.slot != slot):
            if hasattr(self, "slot"):
                n = len(self.sys_acc)
                avg = [round(sum(x[i] for x in self.sys_acc) / n, 1) for i in range(5)]
                con.execute("INSERT OR REPLACE INTO sys5 VALUES(?,?,?,?,?,?)", (self.slot.isoformat(), *avg))
                self.sys_acc = []
            self.slot = slot
        if ts.minute == 0 and ts.second < METER_INTERVAL:   # hourly housekeeping
            con.execute("DELETE FROM sys5 WHERE ts < ?", ((ts - dt.timedelta(days=35)).isoformat(),))
            con.execute("DELETE FROM usage_hour WHERE hour < ?", ((ts - dt.timedelta(days=400)).strftime("%Y-%m-%dT%H"),))
            con.execute("DELETE FROM usage_user_day WHERE day < ?", ((ts - dt.timedelta(days=800)).date().isoformat(),))
        con.commit()
        self.prev, self.prev_sys, self.prev_t = cur, sysn, now
        if dtime:
            _write_json(STATE_DIR / "live.json", live)
        return live


def _write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(obj))
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def meter_loop() -> None:
    m = Meter()
    con = None
    while True:
        try:
            con = con or db()
            m.cycle(LIVE.get(), con)
        except Exception as e:
            print(f"usage meter error: {e}", file=sys.stderr)
            con = None
        time.sleep(METER_INTERVAL)


def usage_summary(cfg: dict, con=None, today: dt.date | None = None) -> dict:
    """Totals for the admin panel and the daily/weekly/monthly reports (local days in cfg['timezone'])."""
    con = con or db()
    tz = _tz(cfg)
    today = today or dt.datetime.now(tz).date()
    week0 = today - dt.timedelta(days=today.weekday())            # Monday
    month0 = today.replace(day=1)
    prev_month_end = month0 - dt.timedelta(days=1)
    periods = {"today": (today, today), "yesterday": (today - dt.timedelta(days=1),) * 2,
               "this_week": (week0, today), "last_7d": (today - dt.timedelta(days=6), today),
               "last_week": (week0 - dt.timedelta(days=7), week0 - dt.timedelta(days=1)),
               "this_month": (month0, today), "last_month": (prev_month_end.replace(day=1), prev_month_end),
               "last_30d": (today - dt.timedelta(days=29), today)}
    out: dict = {"timezone": str(tz), "today": today.isoformat(), "periods": {}}
    for name, (a, b) in periods.items():
        rows = con.execute("SELECT user, SUM(up), SUM(down) FROM usage_user_day WHERE day BETWEEN ? AND ? "
                           "GROUP BY user", (a.isoformat(), b.isoformat())).fetchall()
        users = {u: {"up": up or 0, "down": dn or 0} for u, up, dn in rows}
        out["periods"][name] = {"from": a.isoformat(), "to": b.isoformat(), "users": users,
                                "total": {"up": sum(v["up"] for v in users.values()),
                                          "down": sum(v["down"] for v in users.values())}}
    start = (today - dt.timedelta(days=30)).isoformat()
    out["daily"] = [{"day": d, "up": u or 0, "down": dn or 0} for d, u, dn in con.execute(
        "SELECT day, SUM(up), SUM(down) FROM usage_user_day WHERE day >= ? GROUP BY day ORDER BY day", (start,))]
    out["daily_user"] = {}
    for d, u, up, dn in con.execute("SELECT day, user, up, down FROM usage_user_day WHERE day >= ? ORDER BY day", (start,)):
        out["daily_user"].setdefault(u, []).append({"day": d, "up": up, "down": dn})
    since_h = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=30)).strftime("%Y-%m-%dT%H")
    out["protocols_30d"] = {k: {"up": u or 0, "down": d or 0} for k, u, d in con.execute(
        "SELECT key, SUM(up), SUM(down) FROM usage_hour WHERE kind='proto' AND hour >= ? GROUP BY key", (since_h,))}
    since_24 = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=24)).isoformat()
    out["system_24h"] = [{"ts": t, "cpu": c, "mem": m, "load": l, "rx": rx, "tx": tx} for t, c, m, l, rx, tx in
                         con.execute("SELECT * FROM sys5 WHERE ts >= ? ORDER BY ts", (since_24,))]
    peak = con.execute("SELECT MAX(rx), MAX(tx), MAX(cpu) FROM sys5 WHERE ts >= ?",
                       ((dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=7)).isoformat(),)).fetchone()
    out["peak_7d"] = {"rx_bps": peak[0], "tx_bps": peak[1], "cpu_pct": peak[2]}
    for days in (7, 30):
        since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).isoformat()
        counts = dict(con.execute("SELECT overall, COUNT(*) FROM checks WHERE at > ? GROUP BY overall", (since,)).fetchall())
        n = sum(counts.values())
        out[f"availability_{days}d"] = round(100 * (counts.get("OK", 0) + counts.get("WARN", 0)) / n, 2) if n else None
    try:
        out["live"] = json.loads((STATE_DIR / "live.json").read_text())
    except (OSError, ValueError):
        out["live"] = None
    return out


def usage_report_text(u: dict) -> str:
    """Yesterday every day; last week on Mondays; last month on the 1st."""
    today = dt.date.fromisoformat(u["today"])
    blocks = [("Yesterday", "yesterday")]
    if today.weekday() == 0:
        blocks.append(("Last week", "last_week"))
    if today.day == 1:
        blocks.append(("Last month", "last_month"))
    lines = []
    for label, key in blocks:
        p = u["periods"][key]
        t = p["total"]
        top = sorted(p["users"].items(), key=lambda kv: -(kv[1]["up"] + kv[1]["down"]))[:5]
        who = ", ".join(f"{n} {human_bytes(v['up'] + v['down'])}" for n, v in top) or "no traffic"
        lines.append(f"{label} ({p['from']}..{p['to']}): down {human_bytes(t['down'])}, up {human_bytes(t['up'])}; {who}")
    return "\n".join(lines)


def human_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1000 or unit == "TB":
            return f"{n:.0f} {unit}" if unit in ("B", "KB") else f"{n:.1f} {unit}"
        n /= 1000
    return f"{n:.1f} TB"


def limiter_loop() -> None:
    lim = DeviceLimiter()
    while True:
        try:
            lim.cycle(LIVE.get())
        except Exception as e:
            print(f"device limiter error: {e}", file=sys.stderr)
        time.sleep(LIMIT_INTERVAL)


IOS_APP = "https://apps.apple.com/app/id6596777532"                       # Hiddify Proxy & VPN
ANDROID_APP = "https://play.google.com/store/apps/details?id=app.hiddify.com"
_APP_UA = re.compile(r"hiddify|sing-?box|clash|v2ray|streisand|shadowrocket|nekobox|foxray|karing", re.I)


def is_browser(ua: str, accept: str) -> bool:
    """Phones' VPN apps get the raw list; a person opening the link in Safari/Chrome gets the button page."""
    return not _APP_UA.search(ua) and "text/html" in accept


def landing_page(sub_url: str, test_url: str) -> str:
    q = urllib.parse.quote(sub_url, safe=":/")
    add = f"hiddify://import/{q}#Family"   # ASCII: Hiddify shows a percent-encoded Persian name as-is
    e = html.escape
    return f"""<!doctype html><html lang=fa dir=rtl><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><meta name=robots content=noindex>
<title>اتصال</title><style>
body{{margin:0;font:18px/1.7 -apple-system,system-ui,Tahoma,sans-serif;background:#f2f6f8;color:#14304a}}
main{{max-width:460px;margin:0 auto;padding:28px 20px}}
h1{{font-size:24px;margin:0 0 6px}}
.card{{background:#fff;border-radius:18px;padding:18px 18px 20px;margin:16px 0;box-shadow:0 1px 0 #d9e3ea}}
.n{{display:inline-grid;place-items:center;width:30px;height:30px;border-radius:50%;background:#1f4e79;color:#fff;font-weight:700;margin-left:8px}}
a.b{{display:block;text-align:center;text-decoration:none;font-weight:700;font-size:20px;border-radius:14px;padding:16px;margin-top:12px}}
.p{{background:#1f4e79;color:#fff}} .t{{background:#1aa39a;color:#fff}}
.s{{background:#fff;color:#1f4e79;border:2px solid #1f4e79;font-size:17px;padding:12px}}
small{{color:#5b7083}}
</style></head><body><main>
<h1>سلام 🌷</h1><p>فقط دکمه‌ها را به ترتیب بزنید.</p>
<div class=card><span class=n>۱</span><b>نصب Hiddify (اگر ندارید)</b>
<a class="b s" href="{IOS_APP}">آیفون: App Store</a>
<a class="b s" href="{ANDROID_APP}">اندروید: Google Play</a>
<p><small>بعد از نصب، به همین صفحه برگردید (همان لینک را دوباره باز کنید).</small></p></div>
<div class=card><span class=n>۲</span><b>افزودن به Hiddify</b>
<a class="b p" href="{e(add)}">افزودن به Hiddify</a>
<p><small>Hiddify باز می‌شود. اگر پرسید، «تأیید» یا «Add» را بزنید. بعد دکمه بزرگ وسط را بزنید و «Allow» را بزنید.</small></p></div>
<div class=card><span class=n>۳</span><b>تست</b>
<a class="b t" href="{e(test_url)}">تست اتصال</a>
<p><small>وقتی Hiddify وصل است این دکمه را بزنید و ۱ دقیقه صبر کنید. نتیجه خودکار برای ما می‌آید.</small></p></div>
<p><small>هر وقت خواستید دوباره تست کنید، همین لینک را باز کنید و «تست اتصال» را بزنید. تنظیمات خودکار به‌روز می‌شوند؛ کار دیگری لازم نیست.</small></p>
</main></body></html>"""


class SubHandler(BaseHTTPRequestHandler):
    """Subscription link: https://<cdn-host>:2083/s/<token> -> base64 list of this person's configs.
    Hiddify re-fetches it on its own, so new protocols/servers reach phones without re-importing.
    Only reachable through Cloudflare (firewall). Nothing is logged."""
    server_version = "nginx"
    sys_version = ""
    UPDATE_HOURS = 6

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body: bytes, ctype="text/plain; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        import base64
        path = urllib.parse.urlparse(self.path).path
        if path == "/healthz" and self.client_address[0] == "127.0.0.1":
            return self._send(200, b"ok sub\n")
        m = re.match(r"^/s/([A-Za-z0-9_\-]{16,64})$", path)
        peer = self.headers.get("CF-Connecting-IP") or self.client_address[0]
        if not m or not rate_ok(f"sub:{peer}", 30, 600):
            return self._send(404, b"not found")
        entry = LIVE.get().get("subscriptions", {}).get(m.group(1))
        if not entry:
            return self._send(404, b"not found")
        ua = self.headers.get("User-Agent", "")
        if is_browser(ua, self.headers.get("Accept", "")):
            page = landing_page(entry.get("url") or f"https://{self.headers.get('Host', '')}{path}",
                                entry.get("test_url", ""))
            return self._send(200, page.encode(), "text/html; charset=utf-8", extra={
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:",
                "Referrer-Policy": "no-referrer"})
        return self._send(200, entry["content"].encode(), extra={
            "profile-update-interval": str(self.UPDATE_HOURS),
            "profile-title": "Family",
            "Content-Disposition": 'attachment; filename="family"',
        })


def serve(cfg: dict) -> None:
    servers = []
    LIVE.get()
    threading.Thread(target=limiter_loop, daemon=True).start()
    threading.Thread(target=meter_loop, daemon=True).start()
    for lst in cfg["listeners"]:
        if lst["transport"] == "sub":
            handler = SubHandler
        else:
            handler = type(f"H_{lst['transport']}", (DiagHandler,), {"transport": lst["transport"]})
        for attempt in range(30):  # the AWG address may appear a little after boot
            try:
                httpd = ThreadingHTTPServer((lst["host"], lst["port"]), handler)
                break
            except OSError as e:
                print(f"waiting for {lst['host']}:{lst['port']}: {e}", file=sys.stderr)
                time.sleep(2)
        else:
            print(f"giving up on listener {lst}", file=sys.stderr)
            continue
        if lst.get("tls_cert"):
            import ssl
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            try:
                ctx.load_cert_chain(lst["tls_cert"], lst["tls_key"])
            except OSError as e:
                print(f"no certificate for {lst['transport']}: {e}", file=sys.stderr)
                httpd.server_close()
                continue
            httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        httpd.daemon_threads = True
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        servers.append(httpd)
        print(f"diag listener {lst['transport']} on {lst['host']}:{lst['port']}", flush=True)
    if not servers:
        sys.exit(1)
    while True:
        time.sleep(3600)


# =============================================================== REALITY probe
def _socks5_http_get(proxy_port: int, host: str, port: int, path: str, timeout=10.0) -> str:
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            raise RuntimeError("socks auth failed")
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + struct.pack(">H", port))
        rep = s.recv(10)
        if len(rep) < 2 or rep[1] != 0:
            raise RuntimeError("socks connect failed")
        s.sendall(f"GET {path} HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        return data.decode(errors="replace")
    finally:
        s.close()


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def reality_probe(p: dict, transport: str = "tcp", diag_ip: str = "203.0.113.10") -> dict:
    """End-to-end check: real REALITY handshake + VLESS auth + routing to the diag endpoint."""
    stream = {"network": "raw" if transport == "tcp" else "xhttp", "security": "reality",
              "realitySettings": {"serverName": p["sni"], "fingerprint": "chrome",
                                  "publicKey": p["public_key"], "shortId": p["short_id"]}}
    user = {"id": p["uuid"], "encryption": "none"}
    if transport == "tcp":
        user["flow"] = "xtls-rprx-vision"
    else:
        stream["xhttpSettings"] = {"path": p["xhttp_path"], "mode": "auto"}
    return _vless_probe(p["host"], p["port"], user, stream, diag_ip)


def cert_sha256(path: str) -> str | None:
    """SHA-256 of a PEM certificate's DER bytes (format for Xray pinnedPeerCertSha256)."""
    try:
        import base64
        import hashlib
        pem = Path(path).read_text()
        b64 = "".join(l for l in pem.splitlines() if l and not l.startswith("-----"))
        return hashlib.sha256(base64.b64decode(b64)).hexdigest()
    except (OSError, ValueError):
        return None


def cdn_probe(c: dict, via_edge: bool, diag_ip: str = "203.0.113.10") -> dict:
    """VLESS + XHTTP + TLS. via_edge=False: straight to the local origin with the pinned origin cert.
    via_edge=True: through Cloudflare by hostname, verifying Cloudflare's public certificate."""
    tls = {"serverName": c["host"], "fingerprint": "chrome", "alpn": ["h2", "http/1.1"]}
    if not via_edge:
        pin = c.get("pinned_sha256") or cert_sha256(c.get("cert_file", ""))
        if not pin:
            return {"ok": False, "detail": "origin certificate not readable"}
        tls["pinnedPeerCertSha256"] = pin
    stream = {"network": "xhttp", "security": "tls", "tlsSettings": tls,
              "xhttpSettings": {"path": c["path"], "mode": "packet-up", "host": c["host"]}}
    addr = c["host"] if via_edge else c.get("origin", "127.0.0.1")
    return _vless_probe(addr, c["port"], {"id": c["uuid"], "encryption": "none"}, stream, diag_ip)


def hy2_probe(h: dict, diag_ip: str = "203.0.113.10") -> dict:
    """Hysteria2 (QUIC/UDP + Salamander) with the probe user, pinned to the local self-signed cert."""
    pin = cert_sha256(h.get("cert_file", ""))
    if not pin:
        return {"ok": False, "detail": "hysteria2 certificate not readable"}
    out = {"protocol": "hysteria", "settings": {"version": 2, "address": h["host"], "port": h["port"]},
           "streamSettings": {"network": "hysteria", "security": "tls",
                              "tlsSettings": {"serverName": h["sni"], "alpn": ["h3"], "pinnedPeerCertSha256": pin},
                              "hysteriaSettings": {"version": 2, "auth": h["auth"]},
                              "finalmask": {"udp": [{"type": "salamander", "settings": {"password": h["obfs"]}}]}}}
    return _proxy_probe(out, diag_ip)


def _vless_probe(address: str, port_: int, user: dict, stream: dict, diag_ip: str) -> dict:
    return _proxy_probe({"protocol": "vless", "settings": {"vnext": [
        {"address": address, "port": port_, "users": [user]}]}, "streamSettings": stream}, diag_ip)


def _proxy_probe(outbound: dict, diag_ip: str) -> dict:
    port = _free_port()
    conf = {"log": {"loglevel": "none"},
            "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": {"udp": False}}],
            "outbounds": [outbound]}
    t0 = time.time()
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(conf, f)
        path = f.name
    os.chmod(path, 0o600)
    proc = subprocess.Popen([XRAY_BIN, "run", "-c", path], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        t1 = time.time()
        body = _socks5_http_get(port, diag_ip, 80, "/healthz", timeout=12)
        ok = " 200 " in body.split("\r\n", 1)[0] and "ok " in body
        return {"ok": ok, "rtt_ms": round((time.time() - t1) * 1000), "total_ms": round((time.time() - t0) * 1000),
                "detail": body.strip().splitlines()[-1][:80] if body else "empty"}
    except Exception as e:
        return {"ok": False, "detail": str(e)[:120], "total_ms": round((time.time() - t0) * 1000)}
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        os.unlink(path)


# =============================================================== health checks
def _run(cmd, timeout=10) -> tuple[int, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout + r.stderr).strip()
    except FileNotFoundError:
        return 127, f"{cmd[0]} not found"
    except subprocess.TimeoutExpired:
        return 124, "timeout"


def _check(cid, ok, detail="", severity="critical", scope="server-local", value=None):
    return {"id": cid, "ok": bool(ok), "detail": detail, "severity": severity, "scope": scope, "value": value}


def _unit_active(name: str) -> tuple[bool, str]:
    if not shutil.which("systemctl") or not Path("/run/systemd/system").exists():
        return True, "systemd not running (test environment) - unit state not checked"
    rc, out = _run(["systemctl", "is-active", name])
    return rc == 0, out


def update_activity(cfg: dict, con) -> dict:
    """Per-user 'last seen' from traffic counters + AWG handshakes. No destinations involved."""
    now = utcnow()
    seen = {}
    rc, out = _run([XRAY_BIN, "api", "statsquery", f"--server={cfg['xray_api']}", "-pattern", "user>>>"])
    if rc == 0:
        try:
            totals: dict[str, int] = {}
            for s in json.loads(out).get("stat", []):
                parts = s["name"].split(">>>")
                if len(parts) == 4 and parts[0] == "user" and parts[1] != "probe":
                    totals[parts[1]] = totals.get(parts[1], 0) + int(s.get("value", 0))
            for user, total in totals.items():
                row = con.execute("SELECT last_counter, bytes_total, last_seen FROM activity WHERE user=? AND protocol='xray'",
                                  (user,)).fetchone()
                last_counter, bytes_total, last_seen = row if row else (0, 0, None)
                delta = total - last_counter if total >= last_counter else total  # xray restarted
                if delta > 0:
                    last_seen = now
                con.execute("INSERT OR REPLACE INTO activity VALUES(?,?,?,?,?)",
                            (user, "xray", last_seen, bytes_total + max(delta, 0), total))
        except (ValueError, KeyError):
            pass
    rc, out = _run([AWG_BIN, "show", cfg["awg_interface"], "dump"])
    if rc == 0:
        for line in out.splitlines()[1:]:
            f = line.split("\t")
            if len(f) < 7:
                continue
            user = cfg.get("awg_ips", {}).get(f[3].split("/")[0])
            hs = int(f[4] or 0)
            if user:
                total = int(f[5] or 0) + int(f[6] or 0)
                ls = dt.datetime.fromtimestamp(hs, dt.timezone.utc).replace(microsecond=0).isoformat() if hs else None
                con.execute("INSERT OR REPLACE INTO activity VALUES(?,?,?,?,?)", (user, "awg", ls, total, total))
    con.commit()
    for user, proto, ls, b, _ in con.execute("SELECT * FROM activity"):
        seen.setdefault(user, {})[proto] = {"last_seen": ls, "bytes": b}
    return seen


def run_checks(cfg: dict, include_peers: bool = True) -> dict:
    checks = []
    ok, out = _unit_active("xray")
    checks.append(_check("xray_service", ok, out))
    try:
        socket.create_connection(("127.0.0.1", cfg["xray_port"]), timeout=3).close()
        checks.append(_check("xray_port", True, f"tcp/{cfg['xray_port']} listening"))
    except OSError as e:
        checks.append(_check("xray_port", False, str(e)))
    # REALITY needs the camouflage site for every handshake: DNS + TCP to it must work from here
    target, _, tport = cfg.get("reality_target", cfg["self_probe"]["sni"] + ":443").rpartition(":")
    tport = int(tport or 443)
    try:
        t0 = time.time()
        addr = socket.getaddrinfo(target, tport, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        checks.append(_check("dns_resolve", True, f"{target} -> {addr}", value=round((time.time() - t0) * 1000)))
        try:
            socket.create_connection((addr, tport), timeout=5).close()
            checks.append(_check("reality_target_reachable", True, f"{target}:{tport} reachable"))
        except OSError as e:
            checks.append(_check("reality_target_reachable", False, f"{target}:{tport} {e}"))
    except OSError as e:
        checks.append(_check("dns_resolve", False, f"cannot resolve {target}: {e} (check /etc/resolv.conf, "
                                                   f"Tailscale MagicDNS must be off: tailscale set --accept-dns=false)"))
    for tr in ("tcp", "xhttp"):
        p = dict(cfg["self_probe"], host="127.0.0.1")
        r = reality_probe(p, tr, cfg["diag_ip"])
        checks.append(_check(f"reality_{tr}_selfprobe", r["ok"], r.get("detail", ""), value=r.get("rtt_ms")))
    if cfg.get("hy2"):
        r = hy2_probe(cfg["hy2"], cfg["diag_ip"])
        checks.append(_check("hysteria2_selfprobe", r["ok"], r.get("detail", ""), "warning", value=r.get("rtt_ms")))
    rc, out = _run([AWG_BIN, "show", cfg["awg_interface"]])
    checks.append(_check("awg_interface", rc == 0, out.splitlines()[0] if out else ""))
    if rc == 0:
        _, lp = _run([AWG_BIN, "show", cfg["awg_interface"], "listen-port"])
        port_ok = lp.strip() == str(cfg["awg_port"])
        if not port_ok:  # some userspace builds report 0 via UAPI; verify the socket directly
            _, ss = _run(["ss", "-Hlun", f"sport = :{cfg['awg_port']}"])
            port_ok = f":{cfg['awg_port']}" in ss
        checks.append(_check("awg_port", port_ok, f"udp/{cfg['awg_port']}"))
        _, pl = _run([AWG_BIN, "show", cfg["awg_interface"], "peers"])
        peers = len([l for l in pl.splitlines() if l.strip()])
        want = len(cfg.get("awg_ips", {}))
        checks.append(_check("awg_peers", peers == want, f"{peers} peers configured, expected {want}", "warning"))
    ok, out = _unit_active("vpn-agent-diag")
    checks.append(_check("diag_service", ok, out, "warning"))
    for lst in cfg["listeners"]:
        try:
            if lst["transport"] == "sub":
                import ssl
                ctx = ssl.create_default_context()
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # self-signed origin cert
                with urllib.request.urlopen(f"https://127.0.0.1:{lst['port']}/healthz", timeout=4, context=ctx) as r:
                    checks.append(_check("subscription_listener", r.status == 200, "ok", "warning"))
                continue
            with urllib.request.urlopen(f"http://{lst['host']}:{lst['port']}/healthz", timeout=4) as r:
                checks.append(_check(f"diag_{lst['transport']}", r.status == 200, "ok", "warning"))
        except Exception as e:
            checks.append(_check(f"diag_{lst['transport']}", False, str(e)[:100], "warning"))
    # resources
    du = shutil.disk_usage("/")
    pct = round(du.used / du.total * 100, 1)
    checks.append(_check("disk", pct < 85, f"{pct}% used", "warning", value=pct))
    try:
        mem = dict(l.split(":", 1) for l in Path("/proc/meminfo").read_text().splitlines())
        avail = int(mem["MemAvailable"].split()[0]) / int(mem["MemTotal"].split()[0]) * 100
        checks.append(_check("memory", avail > 10, f"{avail:.0f}% available", "warning", value=round(avail)))
        load1 = os.getloadavg()[0]
        checks.append(_check("load", load1 < (os.cpu_count() or 1) * 2, f"load1={load1:.2f}", "warning", value=load1))
    except Exception:
        pass
    if shutil.which("timedatectl") and Path("/run/systemd/system").exists():
        rc, out = _run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"])
        checks.append(_check("time_sync", out.strip() == "yes", out.strip(), "warning"))
    rc, out = _run(["nft", "list", "table", "inet", "vpnfw"])
    checks.append(_check("firewall", rc == 0, "nftables table vpnfw loaded" if rc == 0 else out[:100]))
    if Path("/var/run/reboot-required").exists():
        checks.append(_check("reboot_required", True, "reboot pending (automatic window)", "info"))
    if cfg.get("cdn"):
        r = cdn_probe(cfg["cdn"], via_edge=False, diag_ip=cfg["diag_ip"])
        checks.append(_check("cdn_origin_selfprobe", r["ok"], r.get("detail", ""), value=r.get("rtt_ms")))
        if include_peers:
            r = cdn_probe(cfg["cdn"], via_edge=True, diag_ip=cfg["diag_ip"])
            checks.append(_check("cdn_edge_probe", r["ok"], r.get("detail", ""), "warning",
                                 scope="eu-synthetic via Cloudflare (NOT a target-network test)",
                                 value=r.get("rtt_ms")))
    if include_peers:
        for p in cfg.get("peer_probes", []):
            r = reality_probe(p, "tcp", cfg["diag_ip"])
            checks.append(_check(f"peer_{p['server']}_reality", r["ok"], r.get("detail", ""), "warning",
                                 scope="eu-synthetic (server-to-server, NOT a target-network test)",
                                 value=r.get("rtt_ms")))
    crit_fail = [c for c in checks if not c["ok"] and c["severity"] == "critical"]
    warn_fail = [c for c in checks if not c["ok"] and c["severity"] == "warning"]
    overall = "FAIL" if crit_fail else ("WARN" if warn_fail else "OK")
    return {"server": cfg["server"], "generated_at": utcnow(), "agent_version": VERSION, "overall": overall,
            "checks": checks,
            "note": "All checks here run from Europe. They prove the server works; they do NOT prove "
                    "reachability from the target mobile network. Only client field reports do."}


def check_and_alert(cfg: dict) -> dict:
    con = db()
    status = run_checks(cfg)
    status["activity"] = update_activity(cfg, con)
    prev = kv_get(con, "check_state", {})
    new_state = {}
    for c in status["checks"]:
        if c["severity"] == "info":
            continue
        p = prev.get(c["id"], {"ok": True, "fails": 0, "alerted": False})
        fails = 0 if c["ok"] else p["fails"] + 1
        alerted = p["alerted"]
        if fails == 2 and not alerted:  # two consecutive failures => alert (avoid flapping)
            send_alert(cfg, f"PROBLEM {c['id']}: {c['detail']} [{c['scope']}]")
            alerted = True
        elif c["ok"] and alerted:
            send_alert(cfg, f"RECOVERED {c['id']}")
            alerted = False
        new_state[c["id"]] = {"ok": c["ok"], "fails": fails, "alerted": alerted}
    kv_set(con, "check_state", new_state)
    con.execute("INSERT INTO checks(at, overall, data) VALUES(?,?,?)",
                (status["generated_at"], status["overall"], json.dumps(status)))
    con.execute("DELETE FROM checks WHERE at < ?", ((dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=30)).isoformat(),))
    con.commit()
    tmp = STATE_DIR / "status.json.tmp"
    tmp.write_text(json.dumps(status, indent=2))
    os.replace(tmp, STATE_DIR / "status.json")
    return status


def daily_report(cfg: dict) -> str:
    con = db()
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=24)).isoformat()
    rows = con.execute("SELECT overall, COUNT(*) FROM checks WHERE at > ? GROUP BY overall", (since,)).fetchall()
    counts = dict(rows)
    total = sum(counts.values()) or 1
    uptime = round(counts.get("OK", 0) * 100 / total + counts.get("WARN", 0) * 100 / total, 1)
    active = [u for u, ls in con.execute("SELECT user, MAX(last_seen) FROM activity GROUP BY user") if ls and ls > since]
    reps = con.execute("SELECT data FROM reports WHERE received_at > ?", (since,)).fetchall()
    verdicts = [json.loads(r[0])["verdict"] for r in reps]
    st = json.loads((STATE_DIR / "status.json").read_text()) if (STATE_DIR / "status.json").exists() else {}
    text = (f"Daily report: health checks OK/WARN {uptime}% of {total} runs; now {st.get('overall', '?')}. "
            f"Users active in 24h: {len(active)}/{len(cfg.get('users', []))}. "
            f"Field tests in 24h: {len(verdicts)} {dict((v, verdicts.count(v)) for v in set(verdicts)) if verdicts else ''}")
    try:
        text += "\n" + usage_report_text(usage_summary(cfg, con))
    except sqlite3.Error:
        pass
    send_alert(cfg, text)
    return text


def export(cfg: dict, n_reports: int = 200) -> dict:
    con = db()
    status = json.loads((STATE_DIR / "status.json").read_text()) if (STATE_DIR / "status.json").exists() else None
    reports = [json.loads(r[0]) for r in
               con.execute("SELECT data FROM reports ORDER BY id DESC LIMIT ?", (n_reports,)).fetchall()]
    hist = [{"at": a, "overall": o} for a, o in
            con.execute("SELECT at, overall FROM checks ORDER BY id DESC LIMIT 2016").fetchall()]
    act = {}
    for user, proto, ls, b, _ in con.execute("SELECT * FROM activity"):
        act.setdefault(user, {})[proto] = {"last_seen": ls, "bytes": b}
    devices = json.loads((STATE_DIR / "devices.json").read_text()) if (STATE_DIR / "devices.json").exists() else {}
    try:
        usage = usage_summary(cfg, con)
    except sqlite3.Error as e:
        usage = {"error": str(e)}
    return {"server": cfg["server"], "exported_at": utcnow(), "status": status, "reports": reports,
            "history": hist, "activity": act, "devices": devices.get("users", {}), "usage": usage}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="vpn-agent")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve")
    c = sub.add_parser("check")
    c.add_argument("--no-alerts", action="store_true")
    sub.add_parser("report")
    e = sub.add_parser("export")
    e.add_argument("-n", type=int, default=200)
    pr = sub.add_parser("probe")
    pr.add_argument("--transport", default="tcp", choices=["tcp", "xhttp"])
    sub.add_parser("version")
    sub.add_parser("live")
    a = ap.parse_args(argv)
    if a.cmd == "live":   # cheap: what the meter wrote in the last ~15 s
        p = STATE_DIR / "live.json"
        print(p.read_text() if p.exists() else "{}")
        return 0
    if a.cmd == "version":
        print(VERSION)
        return 0
    cfg = load_config()
    if a.cmd == "serve":
        serve(cfg)
    elif a.cmd == "check":
        if a.no_alerts:
            cfg["alerts"] = {"backend": "none"}
        st = check_and_alert(cfg)
        print(json.dumps({"overall": st["overall"],
                          "failed": [c["id"] for c in st["checks"] if not c["ok"]]}))
        return 0 if st["overall"] != "FAIL" else 2
    elif a.cmd == "report":
        print(daily_report(cfg))
    elif a.cmd == "export":
        print(json.dumps(export(cfg, a.n)))
    elif a.cmd == "probe":
        print(json.dumps(reality_probe(dict(cfg["self_probe"], host="127.0.0.1"), a.transport, cfg["diag_ip"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
