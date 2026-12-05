#!/usr/bin/env python3
"""Build client configs FROM THE SAME vless:// links a user imports into Hiddify.
This verifies the link format end to end, not just the server config."""
import json
import sys
import urllib.parse
from pathlib import Path

work, state = Path(sys.argv[1]), Path(sys.argv[2])
import os
PORTS = {"mom": (21080, 21081), "dad": (21082, 21083)}
CDN_PORTS = {"mom": 21084, "dad": 21085}
HY_PORTS = {"mom": 21087, "dad": 21088}


def parse(link):
    p = urllib.parse.urlparse(link)
    q = dict(urllib.parse.parse_qsl(p.query))
    return p, q


for user, (sb_port, xh_port) in PORTS.items():
    lines = (state / "out" / "users" / user / "2-config-import.txt").read_text().split()
    main = next(l for l in lines if l.endswith("#S1-Main"))
    backup = next(l for l in lines if l.endswith("#S1-Backup"))

    p, q = parse(main)
    sb = {"log": {"level": "warn"},
          "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": sb_port}],
          "outbounds": [{"type": "vless", "server": p.hostname, "server_port": p.port, "uuid": p.username,
                         "flow": q["flow"],
                         "tls": {"enabled": True, "server_name": q["sni"],
                                 "utls": {"enabled": True, "fingerprint": q["fp"]},
                                 "reality": {"enabled": True, "public_key": q["pbk"], "short_id": q["sid"]}}}]}
    (work / f"sb-{user}.json").write_text(json.dumps(sb, indent=1))
    if user == "mom":  # same credentials on a second device with a different IP
        sb2 = json.loads(json.dumps(sb))
        sb2["inbounds"][0]["listen_port"] = 21086
        sb2["outbounds"][0]["server"] = "45.92.0.1"   # runs in its own namespace/network
        (work / "sb-mom2.json").write_text(json.dumps(sb2, indent=1))

    p, q = parse(backup)
    xh = {"log": {"loglevel": "warning"},
          "inbounds": [{"listen": "127.0.0.1", "port": xh_port, "protocol": "socks", "settings": {"udp": True}}],
          "outbounds": [{"protocol": "vless",
                         "settings": {"vnext": [{"address": p.hostname, "port": p.port,
                                                 "users": [{"id": p.username, "encryption": "none"}]}]},
                         "streamSettings": {"network": "xhttp", "security": "reality",
                                            "xhttpSettings": {"path": q["path"], "mode": q.get("mode", "auto")},
                                            "realitySettings": {"serverName": q["sni"], "fingerprint": q["fp"],
                                                                "publicKey": q["pbk"], "shortId": q["sid"]}}}]}
    (work / f"xh-{user}.json").write_text(json.dumps(xh, indent=1))

    # CDN link: in production the hostname resolves to Cloudflare; in the lab we dial the origin
    # directly and pin its certificate (Cloudflare would present its own public certificate).
    cdn = next(l for l in lines if l.endswith("#S1-CDN"))
    p, q = parse(cdn)
    cx = {"log": {"loglevel": "warning"},
          "inbounds": [{"listen": "127.0.0.1", "port": CDN_PORTS[user], "protocol": "socks", "settings": {"udp": True}}],
          "outbounds": [{"protocol": "vless",
                         "settings": {"vnext": [{"address": "45.90.0.1", "port": p.port,
                                                 "users": [{"id": p.username, "encryption": "none"}]}]},
                         "streamSettings": {"network": "xhttp", "security": "tls",
                                            "xhttpSettings": {"path": q["path"], "mode": q["mode"], "host": q["host"]},
                                            "tlsSettings": {"serverName": q["sni"], "fingerprint": q["fp"],
                                                            "alpn": q["alpn"].split(","),
                                                            "pinnedPeerCertSha256": os.environ["CDN_PIN"]}}}]}
    (work / f"cdn-{user}.json").write_text(json.dumps(cx, indent=1))

    # Hysteria2 link -> sing-box (Hiddify's core) hysteria2 outbound, exactly as Hiddify maps it
    hy = next(l for l in lines if l.endswith("#S1-H2"))
    p, q = parse(hy)
    hc = {"log": {"level": "warn"},
          "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": HY_PORTS[user]}],
          "outbounds": [{"type": "hysteria2", "server": p.hostname, "server_port": p.port,
                         "password": urllib.parse.unquote(p.username),
                         "obfs": {"type": q["obfs"], "password": q["obfs-password"]},
                         "tls": {"enabled": True, "server_name": q["sni"], "insecure": q["insecure"] == "1",
                                 "alpn": ["h3"]}}]}
    (work / f"hy-{user}.json").write_text(json.dumps(hc, indent=1))
print("client configs written")
