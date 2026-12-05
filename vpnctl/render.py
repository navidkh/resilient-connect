"""Render server-side configuration and per-user client profiles from the admin state."""
from __future__ import annotations

import ipaddress
import json
import urllib.parse

from .state import DIAG_IP, State

XHTTP_SOCKET = "/run/xray/xhttp.sock"
DIAG_PORTS = {"reality-tcp": 8088, "reality-xhttp": 8089}
AWG_DIAG_PORT = 8090
CDN_DIAG_PORT = 8091
CDN_CERT = "/etc/xray/cdn.crt"
CDN_KEY = "/etc/xray/cdn.key"
PROBE_EMAIL = "probe"

# Destinations users must never reach through the tunnel (server-local / private nets).
PRIVATE_NETS = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
                "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
                "::1/128", "fc00::/7", "fe80::/10"]


# ======================================================================= server side
def xray_server_config(st: State, server: str, *, loglevel: str = "none",
                       extra_freedom_allow: list[str] | None = None,
                       cdn_cert: str = CDN_CERT, cdn_key: str = CDN_KEY) -> dict:
    srv = st.server(server)
    rx = srv["xray"]["reality"]
    users = st.active_users()
    vision_clients = [{"id": u["uuid"], "flow": "xtls-rprx-vision", "email": u["name"]} for u in users]
    vision_clients.append({"id": srv["probe"]["uuid"], "flow": "xtls-rprx-vision", "email": PROBE_EMAIL})
    xhttp_clients = [{"id": u["uuid"], "email": u["name"]} for u in users]
    xhttp_clients.append({"id": srv["probe"]["uuid"], "email": PROBE_EMAIL})
    sniff = {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True}

    direct = {"tag": "direct", "protocol": "freedom", "settings": {},
              "streamSettings": {"sockopt": {"domainStrategy": "UseIPv4"}}}
    if extra_freedom_allow:  # test harness only: allow lab "internet" ranges
        direct["settings"]["finalRules"] = [{"action": "allow", "ip": extra_freedom_allow},
                                            {"action": "block", "ip": PRIVATE_NETS}]
    cfg = {
        "log": {"loglevel": loglevel, "access": "none", "dnsLog": False},
        "api": {"tag": "api", "services": ["StatsService", "RoutingService"]},
        "stats": {},
        "policy": {
            "levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True, "statsUserOnline": True,
                             "handshake": 8, "connIdle": 300}},
            "system": {"statsInboundUplink": True, "statsInboundDownlink": True},
        },
        "inbounds": [
            {
                "tag": "reality-tcp",
                "listen": "0.0.0.0",
                "port": srv["xray"]["port"],
                "protocol": "vless",
                "settings": {"clients": vision_clients, "decryption": "none",
                             "fallbacks": [{"dest": XHTTP_SOCKET, "xver": 0}]},
                "streamSettings": {
                    "network": "raw",
                    "security": "reality",
                    "realitySettings": {
                        "target": rx["target"],
                        "serverNames": [rx["sni"]],
                        "privateKey": rx["private_key"],
                        "shortIds": rx["short_ids"],
                    },
                },
                "sniffing": sniff,
            },
            {
                "tag": "reality-xhttp",
                "listen": XHTTP_SOCKET + ",0660",
                "protocol": "vless",
                "settings": {"clients": xhttp_clients, "decryption": "none"},
                "streamSettings": {"network": "xhttp",
                                   "xhttpSettings": {"path": srv["xray"]["xhttp_path"], "mode": "auto"}},
                "sniffing": sniff,
            },
            *([{
                "tag": "cdn-xhttp",
                "listen": "0.0.0.0",
                "port": srv["cdn"]["port"],
                "protocol": "vless",
                "settings": {"clients": xhttp_clients, "decryption": "none"},
                "streamSettings": {
                    "network": "xhttp",
                    "security": "tls",
                    "tlsSettings": {"alpn": ["h2", "http/1.1"],
                                    "certificates": [{"certificateFile": cdn_cert, "keyFile": cdn_key}]},
                    "xhttpSettings": {"path": srv["cdn"]["path"], "mode": "auto"},
                },
                "sniffing": sniff,
            }] if srv.get("cdn") else []),
            {"tag": "api", "listen": "127.0.0.1", "port": 10085, "protocol": "dokodemo-door",
             "settings": {"address": "127.0.0.1"}},
        ],
        "outbounds": [
            direct,
            {"tag": "block", "protocol": "blackhole"},
            *[
                {"tag": f"diag-{tag}", "protocol": "freedom",
                 "settings": {"redirect": f"127.0.0.1:{port}", "finalRules": [{"action": "allow"}]}}
                for tag, port in {**DIAG_PORTS, "cdn-xhttp": CDN_DIAG_PORT}.items()
            ],
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"inboundTag": ["api"], "outboundTag": "api"},
                {"inboundTag": ["reality-tcp"], "ip": [DIAG_IP], "outboundTag": "diag-reality-tcp"},
                {"inboundTag": ["reality-xhttp"], "ip": [DIAG_IP], "outboundTag": "diag-reality-xhttp"},
                {"inboundTag": ["cdn-xhttp"], "ip": [DIAG_IP], "outboundTag": "diag-cdn-xhttp"},
                # the internal probe identity may only reach the diagnostic endpoint
                {"user": [PROBE_EMAIL], "outboundTag": "block"},
                # never let tunnel users reach the server's own management ports
                {"ip": [srv["host"]], "outboundTag": "block"},
                {"protocol": ["bittorrent"], "outboundTag": "block"},
                {"port": "25,465,587", "network": "tcp", "outboundTag": "block"},
                {"ip": PRIVATE_NETS, "outboundTag": "block"},
            ],
        },
    }
    return cfg


def awg_server_conf(st: State, server: str) -> str:
    srv = st.server(server)
    a = srv["awg"]
    net = ipaddress.ip_network(a["subnet"])
    p = a["params"]
    lines = [
        "# Managed by vpnctl - do not edit on the server; changes are overwritten.",
        "[Interface]",
        f"PrivateKey = {a['private_key']}",
        f"Address = {net.network_address + 1}/{net.prefixlen}",
        f"ListenPort = {a['port']}",
        f"MTU = {a['mtu']}",
    ]
    lines += [f"{k} = {p[k]}" for k in ("Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4")]
    for u in st.active_users():
        ua = u["awg"].get(server)
        if not ua:
            continue
        lines += ["", f"# user: {u['name']}", "[Peer]", f"PublicKey = {ua['public_key']}",
                  f"PresharedKey = {ua['psk']}", f"AllowedIPs = {ua['ip']}/32"]
    return "\n".join(lines) + "\n"


def server_env(st: State, server: str) -> str:
    srv = st.server(server)
    net = ipaddress.ip_network(srv["awg"]["subnet"])
    return "\n".join([
        f"XRAY_PORT={srv['xray']['port']}",
        f"AWG_PORT={srv['awg']['port']}",
        f"AWG_SUBNET={srv['awg']['subnet']}",
        f"AWG_SERVER_IP={net.network_address + 1}",
        f"AWG_DIAG_PORT={AWG_DIAG_PORT}",
        f"DIAG_IP={DIAG_IP}",
        f"SSH_PORT={srv['ssh_port']}",
        f"ADMIN_USER={st.config['admin']['admin_user']}",
        f"XRAY_VERSION={srv['xray']['version']}",
        f"REBOOT_TIME_UTC={srv['reboot_time_utc']}",
        f"SERVER_NAME={srv['name']}",
        f"CDN_PORT={srv['cdn']['port'] if srv.get('cdn') else 0}",
        f"CDN_HOST={srv['cdn']['host'] if srv.get('cdn') else ''}",
        f"REPORT_HOUR_UTC={int(st.config['alerts'].get('daily_report_hour_utc', 6)):02d}",
        "",
    ])


def probe_params(srv: dict) -> dict:
    rx = srv["xray"]["reality"]
    return {"server": srv["name"], "host": srv["host"], "port": srv["xray"]["port"],
            "uuid": srv["probe"]["uuid"], "public_key": rx["public_key"], "sni": rx["sni"],
            "short_id": rx["short_ids"][0], "xhttp_path": srv["xray"]["xhttp_path"]}


def agent_config(st: State, server: str) -> dict:
    srv = st.server(server)
    net = ipaddress.ip_network(srv["awg"]["subnet"])
    users = st.active_users()
    return {
        "server": srv["name"],
        "location": srv.get("location", ""),
        "provider": srv.get("provider", ""),
        "diag_ip": DIAG_IP,
        "listeners": [
            {"host": "127.0.0.1", "port": DIAG_PORTS["reality-tcp"], "transport": "reality-tcp"},
            {"host": "127.0.0.1", "port": DIAG_PORTS["reality-xhttp"], "transport": "reality-xhttp"},
            {"host": str(net.network_address + 1), "port": AWG_DIAG_PORT, "transport": "awg"},
            *([{"host": "127.0.0.1", "port": CDN_DIAG_PORT, "transport": "cdn-xhttp"}] if srv.get("cdn") else []),
        ],
        "cdn": ({"host": srv["cdn"]["host"], "port": srv["cdn"]["port"], "path": srv["cdn"]["path"],
                 "uuid": srv["probe"]["uuid"], "cert_file": CDN_CERT} if srv.get("cdn") else None),
        "tokens": {u["diag_token"]: u["name"] for u in users},
        "awg_ips": {u["awg"][server]["ip"]: u["name"] for u in users if server in u.get("awg", {})},
        "awg_interface": "awg0",
        "awg_port": srv["awg"]["port"],
        "xray_port": srv["xray"]["port"],
        "xray_api": "127.0.0.1:10085",
        "self_probe": probe_params(srv),
        "reality_target": srv["xray"]["reality"]["target"],
        "peer_probes": [probe_params(s) for n, s in st.servers.items() if n != server],
        "alerts": st.config["alerts"],
        "asn_lookup": bool(st.config.get("privacy", {}).get("asn_lookup", True)),
        "users": [u["name"] for u in users],
        "device_limits": {u["name"]: int(u.get("max_devices") or 0) for u in users if int(u.get("max_devices") or 0) > 0},
    }


# ======================================================================= client side
def _vless_link(user: dict, srv: dict, transport: str, remark: str) -> str:
    rx = srv["xray"]["reality"]
    q = {"encryption": "none", "security": "reality", "sni": rx["sni"], "fp": "chrome",
         "pbk": rx["public_key"], "sid": rx["short_ids"][0]}
    if transport == "tcp":
        q.update({"flow": "xtls-rprx-vision", "type": "tcp"})
    else:
        q.update({"type": "xhttp", "path": srv["xray"]["xhttp_path"], "mode": "auto"})
    return (f"vless://{user['uuid']}@{srv['host']}:{srv['xray']['port']}?"
            + urllib.parse.urlencode(q, quote_via=urllib.parse.quote)
            + "#" + urllib.parse.quote(remark))


def vless_links(st: State, user_name: str) -> list[tuple[str, str]]:
    """(remark, link) for every server x transport, primary transport first."""
    u = st.user(user_name)
    out = []
    for srv in sorted(st.servers.values(), key=lambda s: s["index"]):
        out.append((f"S{srv['index']}-Main", _vless_link(u, srv, "tcp", f"S{srv['index']}-Main")))
    for srv in sorted(st.servers.values(), key=lambda s: s["index"]):
        if srv.get("cdn"):
            out.append((f"S{srv['index']}-CDN", _cdn_link(u, srv, f"S{srv['index']}-CDN")))
    for srv in sorted(st.servers.values(), key=lambda s: s["index"]):
        out.append((f"S{srv['index']}-Backup", _vless_link(u, srv, "xhttp", f"S{srv['index']}-Backup")))
    return out


def _cdn_link(user: dict, srv: dict, remark: str) -> str:
    c = srv["cdn"]
    q = {"encryption": "none", "security": "tls", "sni": c["host"], "fp": "chrome", "alpn": "h2,http/1.1",
         "type": "xhttp", "host": c["host"], "path": c["path"], "mode": "packet-up"}
    return (f"vless://{user['uuid']}@{c['host']}:{c['port']}?"
            + urllib.parse.urlencode(q, quote_via=urllib.parse.quote) + "#" + urllib.parse.quote(remark))


def awg_client_conf(st: State, user_name: str, server: str) -> str:
    u = st.user(user_name)
    srv = st.server(server)
    a = srv["awg"]
    ua = u["awg"][server]
    p = a["params"]
    dns = ", ".join(st.config["defaults"]["client_dns"])
    lines = ["[Interface]", f"PrivateKey = {ua['private_key']}", f"Address = {ua['ip']}/32",
             f"DNS = {dns}", f"MTU = {a['mtu']}"]
    lines += [f"{k} = {p[k]}" for k in ("Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1")]
    lines += ["", "[Peer]", f"PublicKey = {a['public_key']}", f"PresharedKey = {ua['psk']}",
              f"Endpoint = {srv['host']}:{a['port']}", "AllowedIPs = 0.0.0.0/0, ::/0",
              "PersistentKeepalive = 25"]
    return "\n".join(lines) + "\n"


def diag_url(user: dict) -> str:
    return f"http://{DIAG_IP}/t/{user['diag_token']}"
