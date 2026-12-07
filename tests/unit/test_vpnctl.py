import ipaddress
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import urllib.parse
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "server" / "agent"))

from vpnctl import backup, keys, ops, profiles, render  # noqa: E402
from vpnctl.state import State, StateError  # noqa: E402
import vpn_agent  # noqa: E402

XRAY = shutil.which("xray") or os.environ.get("XRAY_BIN") or "/opt/testbin/xray-26.11.9"


@pytest.fixture
def st(tmp_path, monkeypatch):
    monkeypatch.setenv("VPNCTL_HOME", str(tmp_path / "state"))
    s = State.init()
    pub = tmp_path / "id.pub"
    pub.write_text("ssh-ed25519 AAAATEST admin@test\n")
    s.config["admin"]["ssh_public_key_file"] = str(pub)
    s.save()
    ops.add_server(s, "s1", "198.51.100.10", provider="netcup", location="Nuremberg", monthly_cost_eur=3.69)
    ops.add_server(s, "s2", "203.0.113.20", provider="ovh", location="Gravelines", monthly_cost_eur=4.90)
    return s


# ------------------------------------------------------------------ keys
def test_reality_keys_roundtrip():
    k = keys.reality_keypair()
    assert keys.reality_public_from_private(k["private_key"]) == k["public_key"]
    assert "=" not in k["private_key"] and len(k["public_key"]) == 43


def test_wg_keys_roundtrip():
    k = keys.wg_keypair()
    assert keys.wg_public_from_private(k["private_key"]) == k["public_key"]
    assert len(k["public_key"]) == 44


@pytest.mark.parametrize("_", range(200))
def test_awg_params_constraints(_):
    p = keys.awg_obfuscation_params()
    assert p["S1"] + 56 != p["S2"] and p["S2"] + 56 != p["S1"]
    assert p["Jmin"] < p["Jmax"] < 1280
    ranges = [tuple(map(int, p[h].split("-"))) for h in ("H1", "H2", "H3", "H4")]
    for lo, hi in ranges:
        assert 4 < lo < hi < 2**32
    srt = sorted(ranges)
    assert all(srt[i][1] < srt[i + 1][0] for i in range(3)), "header ranges overlap"


# ------------------------------------------------------------------ state + ops
def test_state_permissions(st):
    assert stat.S_IMODE(st.root.stat().st_mode) == 0o700
    for f in ("config.json", "servers.json", "users.json"):
        assert stat.S_IMODE((st.root / f).stat().st_mode) == 0o600


def test_server_requires_ip(st):
    with pytest.raises(ValueError):
        ops.add_server(st, "s3", "example.com")


def test_names_reject_personal_style(st):
    with pytest.raises(StateError):
        ops.add_user(st, "Maman Joon")


def test_users_get_unique_credentials(st):
    a = ops.add_user(st, "mom")
    b = ops.add_user(st, "dad")
    assert a["uuid"] != b["uuid"] and a["diag_token"] != b["diag_token"]
    for srv in ("s1", "s2"):
        assert a["awg"][srv]["private_key"] != b["awg"][srv]["private_key"]
        assert a["awg"][srv]["ip"] != b["awg"][srv]["ip"]
        assert ipaddress.ip_address(a["awg"][srv]["ip"]) in ipaddress.ip_network(st.servers[srv]["awg"]["subnet"])


def test_new_server_provisions_existing_users(st):
    ops.add_user(st, "mom")
    ops.add_server(st, "s3", "192.0.2.50")
    assert "s3" in st.users["mom"]["awg"]


def test_revocation_removes_everywhere(st):
    ops.add_user(st, "mom")
    dad = ops.add_user(st, "dad")
    ops.revoke_user(st, "dad")
    for srv in ("s1", "s2"):
        x = json.dumps(render.xray_server_config(st, srv))
        assert dad["uuid"] not in x and st.users["mom"]["uuid"] in x
        awg = render.awg_server_conf(st, srv)
        assert dad["awg"][srv]["public_key"] not in awg
        ag = render.agent_config(st, srv)
        assert dad["diag_token"] not in ag["tokens"] and "dad" not in ag["users"]
    with pytest.raises(StateError):
        ops.revoke_user(st, "dad")
    with pytest.raises(StateError):
        profiles.build(st, "dad")


def test_rotation_changes_credentials_keeps_ip(st):
    u = ops.add_user(st, "mom")
    old = json.loads(json.dumps(u))
    ops.rotate_user(st, "mom")
    new = st.users["mom"]
    assert new["uuid"] != old["uuid"] and new["diag_token"] != old["diag_token"]
    assert new["awg"]["s1"]["private_key"] != old["awg"]["s1"]["private_key"]
    assert new["awg"]["s1"]["ip"] == old["awg"]["s1"]["ip"]


def test_cost_tracking(st):
    assert ops.monthly_cost(st) == pytest.approx(8.59)


# ------------------------------------------------------------------ render
def _cert(tmp_path):
    c, k = tmp_path / "c.pem", tmp_path / "k.pem"
    if not c.exists():
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-days", "2", "-subj", "/CN=edge.example.com",
                        "-keyout", str(k), "-out", str(c)], check=True, capture_output=True)
    return str(c), str(k)


def test_xray_config_is_valid(st, tmp_path):
    if not Path(XRAY).exists():
        pytest.skip("xray binary not available")
    ops.add_user(st, "mom")
    c, k = _cert(tmp_path)
    cfg = render.xray_server_config(st, "s1", hy2_cert=c, hy2_key=k)
    # use a temp socket path the test user can create
    s = json.dumps(cfg).replace(render.XHTTP_SOCKET, str(tmp_path / "x.sock"))
    p = tmp_path / "x.json"
    p.write_text(s)
    r = subprocess.run([XRAY, "run", "-test", "-c", str(p)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_xray_privacy_and_safety_settings(st):
    cfg = render.xray_server_config(st, "s1")
    assert cfg["log"]["access"] == "none" and cfg["log"]["loglevel"] == "none" and cfg["log"]["dnsLog"] is False
    rules = cfg["routing"]["rules"]
    outs = [r["outboundTag"] for r in rules]
    assert {"protocol": ["bittorrent"], "outboundTag": "block"} in rules
    assert any(r.get("ip") == render.PRIVATE_NETS and r["outboundTag"] == "block" for r in rules)
    assert any(r.get("ip") == ["198.51.100.10"] and r["outboundTag"] == "block" for r in rules)
    # diagnostic routes must come before the probe-user block rule
    assert outs.index("diag-reality-tcp") < outs.index("block")
    api = next(i for i in cfg["inbounds"] if i["tag"] == "api")
    assert api["listen"] == "127.0.0.1"


def test_vless_links(st):
    u = ops.add_user(st, "mom")
    links = render.vless_links(st, "mom")
    assert [r for r, _ in links] == ["S1-Main", "S2-Main", "S1-H2", "S2-H2", "S1-Backup", "S2-Backup"]
    for remark, link in links:
        p = urllib.parse.urlparse(link)
        if "H2" in remark:
            q = dict(urllib.parse.parse_qsl(p.query))
            assert p.scheme == "hysteria2" and p.username == u["hy2_auth"] and p.port == 443
            assert q["obfs"] == "salamander" and q["obfs-password"] and q["insecure"] == "1"
            continue
        q = dict(urllib.parse.parse_qsl(p.query))
        assert p.scheme == "vless" and p.username == u["uuid"] and p.port == 443
        assert q["security"] == "reality" and q["fp"] == "chrome" and q["pbk"] and q["sid"]
        if "Main" in remark:
            assert q["flow"] == "xtls-rprx-vision" and q["type"] == "tcp"
        else:
            assert q["type"] == "xhttp" and q["path"].startswith("/")


def test_awg_client_server_consistency(st):
    ops.add_user(st, "mom")
    server = render.awg_server_conf(st, "s1")
    client = render.awg_client_conf(st, "mom", "s1")
    for k in ("S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4"):
        sv = re.search(rf"^{k} = (.+)$", server, re.M).group(1)
        cv = re.search(rf"^{k} = (.+)$", client, re.M).group(1)
        assert sv == cv, k
    assert f"Endpoint = 198.51.100.10:{st.servers['s1']['awg']['port']}" in client
    assert keys.wg_public_from_private(re.search(r"^PrivateKey = (.+)$", server, re.M).group(1)) \
        == re.search(r"^PublicKey = (.+)$", client, re.M).group(1)


def test_server_env_has_all_template_vars(st):
    env = render.server_env(st, "s1")
    tmpl = (ROOT / "server/lib/nftables.conf.tmpl").read_text()
    for var in set(re.findall(r"@([A-Z_]+)@", tmpl)) - {"WAN_IF", "CDN_SET_ELEMENTS"}:
        assert f"{var}=" in env, var


# ------------------------------------------------------------------ profiles
def test_profile_package(st):
    ops.add_user(st, "mom")
    d = profiles.build(st, "mom")
    names = {p.name for p in d.iterdir()}
    assert {"1-instructions-ios-fa.txt", "2-config-import.txt", "3-test-link-fa.txt",
            "awg-S1.conf", "awg-S2.conf", "onboarding.html"} <= names
    for p in d.iterdir():
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert not str(d).startswith(str(ROOT)), "profiles must never be written inside the repo"
    assert "http://203.0.113.10/t/" in (d / "3-test-link-fa.txt").read_text()
    imp = (d / "2-config-import.txt").read_text().strip().splitlines()
    assert len(imp) == 6 and all(l.startswith(("vless://", "hysteria2://")) for l in imp)


# ------------------------------------------------------------------ backup
def test_backup_roundtrip(st, tmp_path, monkeypatch):
    if not shutil.which("age-keygen"):
        pytest.skip("age not installed")
    ident = tmp_path / "id.txt"
    subprocess.run(["age-keygen", "-o", str(ident)], check=True, capture_output=True)
    rcpt = [l.split(": ")[1] for l in ident.read_text().splitlines() if l.startswith("# public key")][0]
    st.config["admin"]["age_recipient"] = rcpt
    ops.add_user(st, "mom")
    f = backup.create(st, tmp_path / "bk")
    assert b"PrivateKey" not in f.read_bytes() and st.users["mom"]["uuid"].encode() not in f.read_bytes()
    target = tmp_path / "restored"
    backup.restore(f, ident, target=target)
    restored = State.load(target)
    assert restored.users["mom"]["uuid"] == st.users["mom"]["uuid"]
    assert restored.servers["s1"]["xray"]["reality"]["private_key"] == st.servers["s1"]["xray"]["reality"]["private_key"]
    with pytest.raises(StateError):
        backup.restore(f, ident, target=target)


# ------------------------------------------------------------------ agent
def test_report_sanitizer_drops_unknown_fields():
    raw = {"latency": {"median": 120, "p95": 300, "samples": 15, "failures": 0},
           "download_mbps": 12.5, "upload_mbps": 3.1, "stability": {"loss_pct": 0, "attempts": 40, "ok": 40},
           "network_type_user": "cellular", "client": {"ua": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X)",
                                                       "os": "iOS 18.1"},
           "visited": ["https://secret.example"], "started_at": "2026-12-02T10:00:00Z<script>"}
    r = vpn_agent.sanitize_report(raw)
    assert "visited" not in json.dumps(r)
    assert r["started_at"] == "" and r["verdict"] == "GOOD" and r["client"]["os"] == "iOS 18.1"


@pytest.mark.parametrize("lat,loss,dl,want", [(None, 0, 10, "FAILED"), (100, 30, 10, "POOR"),
                                               (100, 0, 0.1, "POOR"), (800, 0, 10, "FAIR"), (100, 1, 10, "GOOD")])
def test_verdicts(lat, loss, dl, want):
    r = vpn_agent.sanitize_report({"latency": {"median": lat, "samples": 0 if lat is None else 10},
                                   "stability": {"loss_pct": loss}, "download_mbps": dl})
    assert r["verdict"] == want


# ------------------------------------------------------------------ repository hygiene
def test_no_secrets_committed_to_repo():
    pat = re.compile(r"(PrivateKey\s*=\s*[A-Za-z0-9+/]{43}=|AGE-SECRET-KEY-1[0-9A-Z]{20,}|"
                     r"-----BEGIN [A-Z ]*PRIVATE KEY-----|\b\d{8,10}:[A-Za-z0-9_-]{35}\b)")
    # every file git would track (committed + untracked-but-not-ignored)
    listed = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT,
                            capture_output=True, text=True)
    files = [ROOT / f for f in listed.stdout.splitlines()] if listed.returncode == 0 else list(ROOT.rglob("*"))
    for p in files:
        if p.is_file() and ".git" not in p.parts and p.suffix not in (".pyc",):
            try:
                txt = p.read_text(errors="ignore")
            except OSError:
                continue
            assert not pat.search(txt), f"possible secret in {p}"


def test_gitignore_blocks_state():
    gi = (ROOT / ".gitignore").read_text()
    for must in (".vpnctl/", "*.age", "generated/", "*.conf.local", "id.txt"):
        assert must in gi


def test_public_ips_filters_placeholders():
    assert vpn_agent.public_ips(["0.0.0.0", "176.10.147.178", "10.0.0.1", "127.0.0.1", "bad", "176.10.147.178"]) \
        == ["176.10.147.178"]


def test_network_for_ips():
    tbl = {"1.1.1.1": {"asn": 197207, "name": "MCI", "cc": "IR"},
           "1.1.1.2": {"asn": 197207, "name": "MCI", "cc": "IR"},
           "2.2.2.2": {"asn": 44244, "name": "Irancell", "cc": "IR"}}
    assert vpn_agent.network_for_ips([], tbl.get) is None
    assert vpn_agent.network_for_ips(["1.1.1.1", "1.1.1.2"], tbl.get)["asn"] == 197207
    multi = vpn_agent.network_for_ips(["1.1.1.1", "2.2.2.2"], tbl.get)
    assert multi["asn"] is None and "AS44244" in multi["name"]


# ------------------------------------------------------------------ admin web UI
def test_webui_auth_csrf_and_user_flow(st, monkeypatch):
    import threading
    import urllib.error
    import urllib.request
    from http.server import ThreadingHTTPServer
    from vpnctl import webui

    st.config["ui"]["allowed_logins"] = ["navid@example.com"]
    st.save()
    webui.Handler.allowed = ["navid@example.com"]
    webui.Cache.at = None
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), webui.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    opener = urllib.request.build_opener(NoRedirect)

    def req(path, data=None, login="navid@example.com"):
        r = urllib.request.Request(base + path, data=data)
        if login:
            r.add_header("Tailscale-User-Login", login)
        try:
            with opener.open(r) as resp:
                return resp.status, resp.read().decode(), dict(resp.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode(), dict(e.headers)

    try:
        assert req("/", login=None)[0] == 403
        assert req("/", login="someone@else.com")[0] == 403
        code, body, _ = req("/")
        assert code == 200 and "Add person" in body and "s1" in body
        # CSRF required
        code, _, hdr = req("/users", data=b"name=mom")
        assert code == 303 and "e=1" in hdr["Location"] and "mom" not in State.load().users
        tok = urllib.parse.quote(webui.CSRF)
        code, _, hdr = req("/users", data=f"name=mom&csrf={tok}".encode())
        assert code == 303 and hdr["Location"].startswith("/user/mom")
        code, body, _ = req("/user/mom")
        assert code == 200 and "vless://" in body and "Share" in body and "<svg" in body
        code, body, hdr = req("/user/mom/awg/1")
        assert code == 200 and "[Interface]" in body and "attachment" in hdr["Content-Disposition"]
        assert req("/report")[0] == 200
        code, _, hdr = req("/user/mom/limit", data=f"devices=2&csrf={tok}".encode())
        assert code == 303 and State.load().users["mom"]["max_devices"] == 2
        code, body, _ = req("/user/mom")
        assert "Devices: up to 2" in body
        # invalid name is rejected, not crashing
        code, _, hdr = req("/users", data=f"name=Bad%20Name&csrf={tok}".encode())
        assert code == 303 and "e=1" in hdr["Location"]
        code, _, hdr = req("/user/mom/revoke", data=f"csrf={tok}".encode())
        assert code == 303
        assert State.load().users["mom"]["status"] == "revoked"
        assert req("/user/mom")[0] == 400
    finally:
        httpd.shutdown()


def test_old_state_gets_new_config_keys(st):
    cfg = json.loads((st.root / "config.json").read_text())
    del cfg["ui"]
    (st.root / "config.json").write_text(json.dumps(cfg))
    assert State.load().config["ui"]["allowed_logins"] == []


def test_vpn_users_cannot_reach_tailscale(st):
    """Tailnet (100.64.0.0/10, fd7a:115c:a1e0::/48, MagicDNS 100.100.100.100) must be unreachable
    for VPN users via Xray routing and via the AmneziaWG forward/input firewall."""
    cfg = render.xray_server_config(st, "s1")
    blocked = next(r["ip"] for r in cfg["routing"]["rules"] if r.get("ip") == render.PRIVATE_NETS)
    nets = [ipaddress.ip_network(n) for n in blocked]
    for addr in ("100.100.100.100", "100.64.0.1", "100.127.255.254", "fd7a:115c:a1e0::1"):
        a = ipaddress.ip_address(addr)
        assert any(a.version == n.version and a in n for n in nets), addr
    tmpl = (ROOT / "server/lib/nftables.conf.tmpl").read_text()
    assert "100.64.0.0/10" in tmpl and 'iifname "awg0" ip daddr @private4 drop' in tmpl
    assert 'iifname "awg0" oifname $WAN accept' in tmpl  # forward only to the internet uplink
    assert 'oifname "tailscale0" ct state new drop' in tmpl  # server never initiates into the tailnet


# ------------------------------------------------------------------ CDN route
def test_cdn_validation(st):
    with pytest.raises(StateError):
        ops.set_cdn(st, "s1", "not a host")
    with pytest.raises(StateError):
        ops.set_cdn(st, "s1", "cdn.example.com", port=1234)   # Cloudflare would not proxy it
    with pytest.raises(StateError):
        ops.set_cdn(st, "s1", "cdn.example.com", port=443)    # REALITY owns 443
    srv = ops.set_cdn(st, "s1", "Edge.Example.com.")
    assert srv["cdn"]["host"] == "edge.example.com" and srv["cdn"]["port"] == 2053
    path = srv["cdn"]["path"]
    assert ops.set_cdn(st, "s1", "edge2.example.com")["cdn"]["path"] == path  # path stable across host changes
    assert "cdn" not in ops.set_cdn(st, "s1", None)


def test_cdn_links_and_config(st, tmp_path):
    u = ops.add_user(st, "mom")
    assert all("CDN" not in r for r, _ in render.vless_links(st, "mom"))
    ops.set_cdn(st, "s1", "edge.example.com")
    links = dict(render.vless_links(st, "mom"))
    assert list(links) == ["S1-Main", "S2-Main", "S1-H2", "S2-H2", "S1-CDN", "S1-Backup", "S2-Backup"]
    p = urllib.parse.urlparse(links["S1-CDN"])
    q = dict(urllib.parse.parse_qsl(p.query))
    assert p.hostname == "edge.example.com" and p.port == 2053 and p.username == u["uuid"]
    assert q["security"] == "tls" and q["type"] == "xhttp" and q["host"] == "edge.example.com"
    assert q["mode"] == "packet-up" and q["path"] == st.servers["s1"]["cdn"]["path"]
    cfg = render.xray_server_config(st, "s1")
    cdn = next(i for i in cfg["inbounds"] if i["tag"] == "cdn-xhttp")
    assert cdn["port"] == 2053 and u["uuid"] in json.dumps(cdn)
    assert {"inboundTag": ["cdn-xhttp"], "ip": [render.DIAG_IP], "outboundTag": "diag-cdn-xhttp"} \
        in cfg["routing"]["rules"]
    ag = render.agent_config(st, "s1")
    assert ag["cdn"]["host"] == "edge.example.com" and any(l["transport"] == "cdn-xhttp" for l in ag["listeners"])
    assert "CDN_PORT=2053" in render.server_env(st, "s1")
    assert render.agent_config(st, "s2")["cdn"] is None
    ops.revoke_user(st, "mom")
    assert u["uuid"] not in json.dumps(render.xray_server_config(st, "s1"))
    if Path(XRAY).exists():  # real Xray validates the rendered config incl. TLS certificate loading
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-days", "2", "-subj", "/CN=edge.example.com",
                        "-keyout", str(tmp_path / "k.pem"), "-out", str(tmp_path / "c.pem")],
                       check=True, capture_output=True)
        ops.add_user(st, "dad")
        cfg = render.xray_server_config(st, "s1", cdn_cert=str(tmp_path / "c.pem"), cdn_key=str(tmp_path / "k.pem"),
                                        hy2_cert=str(tmp_path / "c.pem"), hy2_key=str(tmp_path / "k.pem"))
        f = tmp_path / "x.json"
        f.write_text(json.dumps(cfg).replace(render.XHTTP_SOCKET, str(tmp_path / "x.sock")))
        r = subprocess.run([XRAY, "run", "-test", "-c", str(f)], capture_output=True, text=True)
        assert r.returncode == 0, r.stdout + r.stderr


def test_cdn_firewall_only_cloudflare(st, tmp_path):
    ops.set_cdn(st, "s1", "edge.example.com")
    gen = tmp_path / "b" / "generated"
    gen.mkdir(parents=True)
    shutil.copytree(ROOT / "server", tmp_path / "b", dirs_exist_ok=True)
    (gen / "server.env").write_text(render.server_env(st, "s1"))
    env = {**os.environ, "CDN_SOURCES": "173.245.48.0/20 104.16.0.0/13"}
    r = subprocess.run(["bash", str(tmp_path / "b" / "install.sh"), "render-nft"], capture_output=True, text=True,
                       env=env)
    if "cannot detect WAN" in r.stderr:
        pytest.skip("no default route in this environment")
    assert r.returncode == 0, r.stderr
    assert "elements = { 173.245.48.0/20, 104.16.0.0/13 }" in r.stdout
    assert "tcp dport $CDN_PORT ip saddr @cdn_sources accept" in r.stdout and "define CDN_PORT = 2053" in r.stdout
    assert "tcp dport $SUB_PORT ip saddr @cdn_sources accept" in r.stdout and "define SUB_PORT = 2083" in r.stdout
    assert "udp dport $HY2_PORT accept" in r.stdout and "define HY2_PORT = 443" in r.stdout


def test_cloudflare_is_not_reported_as_operator():
    tbl = {"1.1.1.1": {"asn": 197207, "name": "MCI", "cc": "IR"},
           "104.16.0.1": {"asn": 13335, "name": "CLOUDFLARENET", "cc": "US"}}
    assert vpn_agent.network_for_ips(["104.16.0.1", "1.1.1.1"], tbl.get)["asn"] == 197207


# ------------------------------------------------------------------ device limits
def test_device_limit_first_come_first_served(tmp_path, monkeypatch):
    monkeypatch.setattr(vpn_agent, "STATE_DIR", tmp_path)
    monkeypatch.setattr(vpn_agent, "send_alert", lambda cfg, text: alerts.append(text))
    alerts, applied = [], {}
    lim = vpn_agent.DeviceLimiter(run=lambda cfg, user, ips: applied.__setitem__(user, set(ips)))
    cfg = {"device_limits": {"mom": 2}, "xray_api": "x"}
    A, B, C = "5.1.1.1", "5.1.1.2", "5.1.1.3"
    t = 1000.0
    lim.cycle(cfg, {"mom": [A]}, t)
    lim.cycle(cfg, {"mom": [A, B]}, t + 15)
    assert applied.get("mom", set()) == set()
    s = lim.cycle(cfg, {"mom": [A, B, C, "0.0.0.0", "104.16.0.5"]}, t + 30)   # placeholder + Cloudflare ignored
    assert applied["mom"] == {C} and s["mom"] == {"limit": 2, "connected": 2, "refused": 1}
    assert len(alerts) == 1 and "mom" in alerts[0] and C not in alerts[0]       # no IPs in alerts
    lim.cycle(cfg, {"mom": [A, B, C]}, t + 45)
    assert len(alerts) == 1                                                       # no alert spam
    # B leaves; after the grace period its slot goes to the waiting device C
    lim.cycle(cfg, {"mom": [A, C]}, t + 60)
    assert applied["mom"] == {C}
    lim.cycle(cfg, {"mom": [A, C]}, t + 60 + vpn_agent.GRACE_S + 1)
    assert applied["mom"] == set()
    assert "5.1.1" not in (tmp_path / "devices.json").read_text()                # only counts persisted


def test_device_limit_removed_unblocks(tmp_path, monkeypatch):
    monkeypatch.setattr(vpn_agent, "STATE_DIR", tmp_path)
    monkeypatch.setattr(vpn_agent, "send_alert", lambda cfg, text: None)
    applied = {}
    lim = vpn_agent.DeviceLimiter(run=lambda cfg, user, ips: applied.__setitem__(user, set(ips)))
    lim.cycle({"device_limits": {"mom": 1}, "xray_api": "x"}, {"mom": ["5.1.1.1", "5.1.1.2"]}, 1000)
    assert applied["mom"] == {"5.1.1.2"}
    lim.cycle({"device_limits": {}, "xray_api": "x"}, {}, 1015)
    assert applied["mom"] == set()


def test_device_limit_in_config(st):
    ops.add_user(st, "mom")
    ops.add_user(st, "dad")
    with pytest.raises(StateError):
        ops.set_device_limit(st, "mom", 50)
    ops.set_device_limit(st, "mom", 2)
    ag = render.agent_config(st, "s1")
    assert ag["device_limits"] == {"mom": 2}
    assert "RoutingService" in render.xray_server_config(st, "s1")["api"]["services"]
    ops.set_device_limit(st, "mom", 0)
    assert render.agent_config(st, "s1")["device_limits"] == {}


# ------------------------------------------------------------------ Hysteria2 + subscription link
def test_hysteria2_per_user_and_revocation(st):
    u = ops.add_user(st, "mom")
    ops.add_user(st, "dad")
    hy = next(i for i in render.xray_server_config(st, "s1")["inbounds"] if i["tag"] == "hy2")
    auths = {c["email"]: c["auth"] for c in hy["settings"]["clients"]}
    assert auths["mom"] == u["hy2_auth"] and auths["dad"] != u["hy2_auth"] and len(set(auths.values())) == 3
    assert hy["streamSettings"]["finalmask"]["udp"][0]["type"] == "salamander"
    assert hy["streamSettings"]["finalmask"]["udp"][0]["settings"]["password"] == st.servers["s1"]["hy2"]["obfs"]
    old = u["hy2_auth"]
    ops.rotate_user(st, "mom")
    assert old not in json.dumps(render.xray_server_config(st, "s1"))
    ops.revoke_user(st, "mom")
    assert "mom" not in json.dumps(render.xray_server_config(st, "s1")["inbounds"])
    # diag routing: the hysteria2 inbound reaches only its own diag port
    rules = render.xray_server_config(st, "s1")["routing"]["rules"]
    assert {"inboundTag": ["hy2"], "ip": [render.DIAG_IP], "outboundTag": "diag-hy2"} in rules


def test_migration_adds_new_secrets(st):
    ops.add_user(st, "mom")
    raw = json.loads((st.root / "users.json").read_text())
    for k in ("hy2_auth", "sub_token"):
        raw["mom"].pop(k)
    (st.root / "users.json").write_text(json.dumps(raw))
    srv = json.loads((st.root / "servers.json").read_text())
    srv["s1"].pop("hy2")
    (st.root / "servers.json").write_text(json.dumps(srv))
    st2 = State.load()
    assert st2.users["mom"]["hy2_auth"] and st2.users["mom"]["sub_token"] and st2.servers["s1"]["hy2"]["obfs"]
    assert State.load().users["mom"]["sub_token"] == st2.users["mom"]["sub_token"]  # persisted, stable


def test_subscription_link(st):
    import base64
    u = ops.add_user(st, "mom")
    assert render.subscription_url(st, "mom") is None  # needs the Cloudflare hostname
    assert render.agent_config(st, "s1")["subscriptions"] == {}
    with pytest.raises(StateError):
        ops.set_cdn(st, "s1", "edge.example.com", port=2083)
    ops.set_cdn(st, "s1", "edge.example.com")
    url = render.subscription_url(st, "mom")
    assert url == f"https://edge.example.com:2083/s/{u['sub_token']}"
    subs = render.agent_config(st, "s1")["subscriptions"]
    entry = subs[u["sub_token"]]
    lines = base64.b64decode(entry["content"]).decode().split()
    assert lines == [l for _, l in render.vless_links(st, "mom")]
    assert entry["test_url"] == render.diag_url(u) and entry["url"] == url
    assert any(l.startswith("hysteria2://") for l in lines)
    assert any(l["transport"] == "sub" and l["port"] == 2083 for l in render.agent_config(st, "s1")["listeners"])
    old = u["sub_token"]
    ops.rotate_user(st, "mom")
    assert old not in render.agent_config(st, "s1")["subscriptions"]
    ops.revoke_user(st, "mom")
    assert render.agent_config(st, "s1")["subscriptions"] == {}


def test_subscription_server(st, monkeypatch):
    import threading
    import urllib.error
    import urllib.request
    from http.server import ThreadingHTTPServer
    u = ops.add_user(st, "mom")
    ops.set_cdn(st, "s1", "edge.example.com")
    cfg = render.agent_config(st, "s1")
    monkeypatch.setattr(vpn_agent.LIVE, "get", lambda: cfg)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), vpn_agent.SubHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"

    def get(path, ua="HiddifyNext/2.5.7 (ios)", accept="*/*"):
        r = urllib.request.Request(base + path, headers={"User-Agent": ua, "Accept": accept})
        try:
            with urllib.request.urlopen(r) as resp:
                return resp.status, resp.read().decode(), dict(resp.headers)
        except urllib.error.HTTPError as e:
            return e.code, "", {}
    try:
        code, body, hdr = get(f"/s/{u['sub_token']}")
        assert code == 200 and body == cfg["subscriptions"][u["sub_token"]]["content"]
        assert hdr["profile-update-interval"] == "6"
        code, page, hdr = get(f"/s/{u['sub_token']}", ua="Mozilla/5.0 (iPhone) Safari", accept="text/html,*/*")
        assert code == 200 and "hiddify://import/https://edge.example.com:2083/s/" in page
        assert render.diag_url(u) in page and "vless://" not in page and "default-src 'none'" in hdr["Content-Security-Policy"]
        assert get("/s/" + "x" * 24)[0] == 404
        assert get("/")[0] == 404 and get("/t/abc")[0] == 404
    finally:
        httpd.shutdown()


def test_ui_offers_one_link_when_cdn_set(st):
    ops.add_user(st, "mom")
    from vpnctl import webui
    assert "Send this one message" not in webui.view_user(st, "mom")
    ops.set_cdn(st, "s1", "edge.example.com")
    page = webui.view_user(st, "mom")
    assert "Send this one message" in page and render.subscription_url(st, "mom") in page
    msg = profiles.message_sub_fa(render.subscription_url(st, "mom"))
    assert msg.rstrip().endswith(render.subscription_url(st, "mom")) and "Hiddify" in msg
    assert "Older way" in page


def test_beta_pinned_hysteria2_only_for_beta_user(st):
    ops.add_user(st, "mom")
    ops.add_user(st, "navid")
    st.servers["s1"]["hy2"]["pin"] = "AB:" * 31 + "CD"
    st.user("navid")["beta"] = True
    nav = dict(render.vless_links(st, "navid"))
    assert "S1-H2-pin" in nav and "S1-H2-pin" not in dict(render.vless_links(st, "mom"))
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(nav["S1-H2-pin"]).query))
    assert q["pinSHA256"] == "AB:" * 31 + "CD" and "insecure" not in q
    assert "insecure" in dict(urllib.parse.parse_qsl(urllib.parse.urlparse(nav["S1-H2"]).query))


def test_hy2_real_certificate_domain(st):
    ops.add_user(st, "mom")
    ops.set_cdn(st, "s1", "edge.example.com")
    with pytest.raises(StateError):
        ops.set_hy2_domain(st, "s1", "edge.example.com")      # must differ from the CDN name
    with pytest.raises(StateError):
        ops.set_hy2_domain(st, "s1", "example.com")           # sub-name only
    ops.set_hy2_domain(st, "s1", "H2.Example.com")
    link = dict(render.vless_links(st, "mom"))["S1-H2"]
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(link).query))
    assert q["sni"] == "h2.example.com" and "insecure" not in q
    assert urllib.parse.urlparse(link).hostname == st.servers["s1"]["host"]   # connects by IP, no DNS record
    assert "HY2_DOMAIN=h2.example.com" in render.server_env(st, "s1")
    assert render.agent_config(st, "s1")["hy2"]["sni"] == "h2.example.com"
    assert dict(render.vless_links(st, "mom"))["S1-Main"].startswith("vless://")  # others unchanged
    ops.set_hy2_domain(st, "s1", None)
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(dict(render.vless_links(st, "mom"))["S1-H2"]).query))
    assert q["insecure"] == "1" and "HY2_DOMAIN=\n" in render.server_env(st, "s1") + "\n"


def test_cloudflare_token_never_in_repo_or_state(st):
    assert "cloudflare.token" not in json.dumps(st.servers)
    txt = (ROOT / "server" / "install.sh").read_text()
    assert 'CF_DNS_API_TOKEN="$(cat "$CF_TOKEN_FILE")"' in txt   # read on the server only, never rendered


# ------------------------------------------------------------------ usage meter
def _fake_proc(d, cpu=(100, 0, 100, 800, 0), rx=1000, tx=2000):
    (d / "net").mkdir(parents=True, exist_ok=True)
    (d / "stat").write_text("cpu  " + " ".join(map(str, cpu + (0, 0, 0))) + "\n")
    (d / "loadavg").write_text("0.50 0.40 0.30 1/100 1\n")
    (d / "meminfo").write_text("MemTotal: 2048000 kB\nMemAvailable: 1024000 kB\n")
    (d / "uptime").write_text("3600.0 100.0\n")
    (d / "net/route").write_text("Iface\tDestination\tGateway\neth0\t00000000\t0101A8C0\n")
    (d / "net/dev").write_text("h1\nh2\n  eth0: %d 0 0 0 0 0 0 0 %d 0 0 0 0 0 0 0\n" % (rx, tx))


def test_meter_counts_deltas_per_user_and_protocol(tmp_path, monkeypatch):
    monkeypatch.setattr(vpn_agent, "STATE_DIR", tmp_path / "state")
    monkeypatch.setattr(vpn_agent, "PROC", tmp_path / "proc")
    _fake_proc(tmp_path / "proc")
    samples = iter([
        {"user": {"mom": [1000, 5000]}, "proto": {"hy2": [1000, 5000]}},
        {"user": {"mom": [3000, 15000], "dad": [100, 200]}, "proto": {"hy2": [3100, 15200]}},
        {"user": {"mom": [500, 1000], "dad": [100, 200]}, "proto": {"hy2": [600, 1200]}},  # xray restarted
    ])
    monkeypatch.setattr(vpn_agent, "read_counters", lambda cfg: next(samples))
    cfg = {"timezone": "Europe/Stockholm"}
    con = vpn_agent.db()
    m = vpn_agent.Meter()
    t0 = 1_800_000_000.0
    m.cycle(cfg, con, now=t0)                      # baseline: nothing counted
    _fake_proc(tmp_path / "proc", cpu=(150, 0, 150, 1000, 0), rx=1000 + 15 * 125_000, tx=2000)
    live = m.cycle(cfg, con, now=t0 + 15)
    assert live["user"]["mom"] == {"up_bps": round(2000 * 8 / 15), "down_bps": round(10000 * 8 / 15)}
    assert live["system"]["nic_rx_bps"] == 1_000_000 and live["system"]["cpu_pct"] == 33.3
    assert live["system"]["mem_used_pct"] == 50.0 and live["system"]["load"][0] == 0.5
    m.cycle(cfg, con, now=t0 + 30)
    rows = dict((u, (up, dn)) for _, u, up, dn in con.execute("SELECT * FROM usage_user_day"))
    assert rows["mom"] == (2000 + 500, 10000 + 1000)          # restart counted from zero, not negative
    assert rows["dad"] == (100, 200)                           # new small counter counted from zero
    assert json.loads((tmp_path / "state" / "live.json").read_text())["user"]["mom"]["down_bps"] > 0
    # no IPs, no destinations stored anywhere
    dump = "\n".join(con.iterdump())
    assert "45." not in dump and "." not in "".join(r[1] for r in con.execute("SELECT * FROM usage_user_day"))


def test_usage_summary_periods_and_report(tmp_path, monkeypatch):
    import datetime as _dt
    monkeypatch.setattr(vpn_agent, "STATE_DIR", tmp_path)
    con = vpn_agent.db()
    today = _dt.date(2026, 12, 7)                       # a Monday
    rows = [("2026-12-06", "mom", 1_000_000, 9_000_000_000), ("2026-12-07", "mom", 5, 7),
            ("2026-12-01", "dad", 2_000_000, 3_000_000), ("2026-11-15", "mom", 1, 1_000_000)]
    con.executemany("INSERT INTO usage_user_day VALUES(?,?,?,?)", rows)
    con.commit()
    u = vpn_agent.usage_summary({"timezone": "Europe/Stockholm"}, con, today=today)
    p = u["periods"]
    assert p["today"]["total"] == {"up": 5, "down": 7}
    assert p["yesterday"]["users"]["mom"]["down"] == 9_000_000_000
    assert p["last_week"]["from"] == "2026-11-30" and p["last_week"]["total"]["down"] == 9_003_000_000
    assert p["this_month"]["total"]["down"] == 9_003_000_007 and p["last_month"]["total"]["down"] == 1_000_000
    txt = vpn_agent.usage_report_text(u)
    assert "Yesterday" in txt and "Last week" in txt and "mom 9.0 GB" in txt and "Last month" not in txt
    assert vpn_agent.human_bytes(1_500_000) == "1.5 MB"



def test_landing_page_has_store_links():
    page = vpn_agent.landing_page("https://edge.example.com:2083/s/abc", "http://203.0.113.10/t/x")
    assert "https://apps.apple.com/app/id6596777532" in page
    assert "https://play.google.com/store/apps/details?id=app.hiddify.com" in page
    assert page.index("App Store") < page.index("hiddify://import/")   # install first, then add


def test_usage_page_and_live_payload(st):
    from vpnctl import usage_view
    ops.add_user(st, "mom")
    ex = {"s1": {"usage": {"timezone": "Europe/Stockholm", "today": "2026-12-07",
                           "periods": {"this_month": {"from": "2026-12-01", "to": "2026-12-07",
                                                      "users": {"mom": {"up": 10**8, "down": 3 * 10**9}},
                                                      "total": {"up": 10**8, "down": 3 * 10**9}}},
                           "daily": [{"day": "2026-12-07", "up": 1, "down": 2}], "daily_user": {},
                           "protocols_30d": {"hy2": {"up": 1, "down": 3}}, "system_24h": [], "peak_7d": {},
                           "availability_7d": 99.5, "availability_30d": None,
                           "live": {"user": {"mom": {"up_bps": 1000, "down_bps": 2_000_000}},
                                    "total": {"up_bps": 1000, "down_bps": 2_000_000},
                                    "system": {"cpu_pct": 12.5, "mem_used_pct": 40}}}}}
    page = usage_view.view(st, ex, {}, 6.24, [])
    assert "3.1 GB" in page and "H2 (calls)" in page and "99.5%" in page and "2.0 Mbit/s" in page
    assert "<script" in page and "/api/live" in page
    p = usage_view.live_payload(st, {"s1": ex["s1"]["usage"]["live"]})
    assert p["online"] == 1 and p["total"] == [1000, 2_000_000] and p["servers"]["s1"]["cpu_pct"] == 12.5
