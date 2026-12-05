"""Server and user lifecycle operations on the admin state (no network access here)."""
from __future__ import annotations

import ipaddress
import re
import secrets

from . import keys
from .state import State, StateError, check_name, now

CLOUDFLARE_HTTPS_PORTS = {443, 2053, 2083, 2087, 2096, 8443}


# ---------------------------------------------------------------- servers
def add_server(st: State, name: str, host: str, *, provider: str = "", location: str = "",
               monthly_cost_eur: float = 0.0, ssh_port: int = 22, ssh_user: str = "root",
               sni: str | None = None, awg_port: int | None = None) -> dict:
    check_name(name)
    if name in st.servers:
        raise StateError(f"Server '{name}' already exists")
    ipaddress.ip_address(host)  # require a literal IP: no DNS dependency for clients
    idx = 1 + max([s["index"] for s in st.servers.values()], default=0)
    if idx > 200:
        raise StateError("Too many servers")
    d = st.config["defaults"]
    sni = sni or d["reality_sni"]
    port = awg_port or d.get("awg_port") or secrets.SystemRandom().randint(20000, 59999)
    reboot_slots = ["03:10", "04:40", "02:20", "05:20"]
    srv = {
        "name": name,
        "host": host,
        "ssh_port": ssh_port,
        "ssh_user": ssh_user,
        "provider": provider,
        "location": location,
        "monthly_cost_eur": float(monthly_cost_eur),
        "index": idx,
        "created": now(),
        "bootstrapped": False,
        "reboot_time_utc": reboot_slots[(idx - 1) % len(reboot_slots)],
        "xray": {
            "version": d["xray_version"],
            "port": 443,
            "reality": {
                **keys.reality_keypair(),
                "short_ids": [keys.short_id(4), keys.short_id(8)],
                "sni": sni,
                "target": f"{sni}:443",
            },
            "xhttp_path": keys.xhttp_path(),
        },
        "awg": {
            "port": int(port),
            "mtu": int(d.get("awg_mtu", 1280)),
            "subnet": f"10.66.{idx}.0/24",
            **keys.wg_keypair(),
            "params": keys.awg_obfuscation_params(),
        },
        "hy2": {"port": 443, "obfs": keys.token(16)},
        # internal synthetic user for health probes; never handed to a person
        "probe": {"uuid": keys.new_uuid()},
    }
    st.servers[name] = srv
    # give every existing active user an AmneziaWG identity on the new server
    for u in st.active_users():
        _ensure_awg_identity(st, u, srv)
    st.save()
    return srv


def remove_server(st: State, name: str) -> None:
    st.server(name)
    del st.servers[name]
    for u in st.users.values():
        u.get("awg", {}).pop(name, None)
    st.save()


def set_server_host(st: State, name: str, host: str, ssh_user: str = "root") -> dict:
    """Point a logical server at a new IP (replacement VPS). Keys are kept unless rotated."""
    ipaddress.ip_address(host)
    srv = st.server(name)
    srv["host"] = host
    srv["ssh_user"] = ssh_user
    srv["bootstrapped"] = False
    st.save()
    return srv


def rotate_server_keys(st: State, name: str) -> dict:
    """New REALITY keys, short IDs, xhttp path and AWG server key + obfuscation params.
    All user profiles for this server must be re-sent afterwards."""
    srv = st.server(name)
    srv["xray"]["reality"].update(keys.reality_keypair())
    srv["xray"]["reality"]["short_ids"] = [keys.short_id(4), keys.short_id(8)]
    srv["xray"]["xhttp_path"] = keys.xhttp_path()
    srv["awg"].update(keys.wg_keypair())
    srv["awg"]["params"] = keys.awg_obfuscation_params()
    srv["probe"]["uuid"] = keys.new_uuid()
    srv["hy2"]["obfs"] = keys.token(16)
    srv["rotated"] = now()
    st.save()
    return srv


# ---------------------------------------------------------------- users
def _used_host_ids(st: State, server: str) -> set[int]:
    used = set()
    for u in st.users.values():
        a = u.get("awg", {}).get(server)
        if a:
            used.add(int(a["ip"].split(".")[-1]))
    return used


def _ensure_awg_identity(st: State, user: dict, srv: dict) -> None:
    user.setdefault("awg", {})
    if srv["name"] in user["awg"]:
        return
    used = _used_host_ids(st, srv["name"])
    free = [i for i in range(2, 255) if i not in used]
    if not free:
        raise StateError(f"No free AmneziaWG addresses on {srv['name']}")
    net = ipaddress.ip_network(srv["awg"]["subnet"])
    user["awg"][srv["name"]] = {
        **keys.wg_keypair(),
        "psk": keys.wg_psk(),
        "ip": str(net.network_address + free[0]),
    }


def add_user(st: State, name: str, note: str = "") -> dict:
    check_name(name)
    if name in st.users:
        raise StateError(f"User '{name}' already exists (revoked users keep their name; pick another)")
    if len(st.active_users()) >= 25:
        raise StateError("User limit reached (design target is 10-15 users)")
    u = {
        "name": name,
        "status": "active",
        "created": now(),
        "note": note[:80],   # free text for the admin; do not store personal data
        "uuid": keys.new_uuid(),
        "diag_token": keys.token(),
        "hy2_auth": keys.token(18),
        "sub_token": keys.token(18),
        "awg": {},
    }
    st.users[name] = u
    for srv in st.servers.values():
        _ensure_awg_identity(st, u, srv)
    st.save()
    return u


def revoke_user(st: State, name: str) -> dict:
    u = st.user(name)
    if u["status"] != "active":
        raise StateError(f"User '{name}' is already {u['status']}")
    u["status"] = "revoked"
    u["revoked"] = now()
    st.save()
    return u


def rotate_user(st: State, name: str) -> dict:
    """Issue completely new credentials (e.g. phone lost or profile leaked)."""
    u = st.user(name)
    if u["status"] != "active":
        raise StateError("Only active users can be rotated")
    u["uuid"] = keys.new_uuid()
    u["diag_token"] = keys.token()
    u["hy2_auth"] = keys.token(18)
    u["sub_token"] = keys.token(18)   # the old subscription link stops working too
    old_ips = {s: a["ip"] for s, a in u.get("awg", {}).items()}
    u["awg"] = {}
    for srv in st.servers.values():
        _ensure_awg_identity(st, u, srv)
        # keep the same tunnel IP so nothing else changes
        if srv["name"] in old_ips:
            u["awg"][srv["name"]]["ip"] = old_ips[srv["name"]]
    u["rotated"] = now()
    st.save()
    return u


def set_cdn(st: State, name: str, hostname: str | None, port: int = 2053) -> dict:
    """Enable (hostname) or disable (None) the CDN route for a server.

    The hostname must be a Cloudflare-proxied (orange cloud) DNS record pointing at the server IP,
    with SSL/TLS mode "Full". Clients connect to Cloudflare; Cloudflare connects to the server on `port`.
    """
    srv = st.server(name)
    if hostname is None:
        srv.pop("cdn", None)
    else:
        hostname = hostname.strip().lower().rstrip(".")
        if not re.match(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", hostname):
            raise StateError(f"'{hostname}' is not a valid hostname")
        if port not in CLOUDFLARE_HTTPS_PORTS:
            raise StateError(f"Cloudflare only proxies HTTPS on ports {sorted(CLOUDFLARE_HTTPS_PORTS)}")
        if port in (443, srv["xray"]["port"]):
            raise StateError("port 443 is used by REALITY; use e.g. 2053")
        if port == 2083:
            raise StateError("port 2083 is used for subscription links; use e.g. 2053")
        old = srv.get("cdn") or {}
        srv["cdn"] = {"host": hostname, "port": int(port), "path": old.get("path") or keys.xhttp_path()}
    st.save()
    return srv


def set_hy2_domain(st: State, name: str, domain: str | None) -> dict:
    """Use a real Let's Encrypt certificate for Hysteria2 (removes Hiddify's 'insecure' label)."""
    srv = st.server(name)
    if domain:
        domain = domain.strip().lower().rstrip(".")
        if not re.match(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", domain):
            raise StateError(f"'{domain}' is not a valid hostname")
        if domain.count(".") < 2:
            raise StateError("use a sub-name such as h2.example.com (the main domain stays free)")
        if srv.get("cdn") and srv["cdn"]["host"] == domain:
            raise StateError("use a different name than the CDN hostname, e.g. h2.<your-domain>")
        srv["hy2"]["domain"] = domain
    else:
        srv["hy2"].pop("domain", None)
    st.save()
    return srv


def set_device_limit(st: State, name: str, limit: int) -> dict:
    """Max simultaneous devices for a user (0 = unlimited). Counted as distinct client IPs."""
    u = st.user(name)
    if u["status"] != "active":
        raise StateError(f"{name} is {u['status']}")
    if not 0 <= int(limit) <= 20:
        raise StateError("limit must be between 0 (unlimited) and 20")
    u["max_devices"] = int(limit)
    st.save()
    return u


def monthly_cost(st: State) -> float:
    return round(sum(float(s.get("monthly_cost_eur", 0)) for s in st.servers.values()), 2)
