#!/usr/bin/env python3
"""E2E assertions. phase1/phase2 run inside the client namespace; 'agent' runs on the host."""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

WORK = Path(os.environ["WORK"])
STATE = Path(os.environ["VPNCTL_HOME"])
DIAG = "http://203.0.113.10"
VIA = {"mom-vision": 21080, "mom-xhttp": 21081, "dad-vision": 21082, "dad-xhttp": 21083,
       "mom-cdn": 21084, "dad-cdn": 21085, "mom-device2": 21086, "mom-hy2": 21087, "dad-hy2": 21088}
results = []


def curl(url, via=None, data=None, timeout=10, extra=()):
    cmd = (["ip", "netns", "exec", "rc-cli2"] if via == "mom-device2" else []) + ["curl", "-sS", "-m", str(timeout), "-o", "-", "-w", "\n%{http_code}"]
    if via:
        cmd += ["-x", f"socks5h://127.0.0.1:{VIA[via]}"]
    if data is not None:
        cmd += ["-H", "Content-Type: application/json", "--data-binary", "@-"]
    cmd += list(extra) + [url]
    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
    r = subprocess.run(cmd, input=data.encode() if isinstance(data, str) else data, capture_output=True, env=env)
    out = r.stdout.decode(errors="replace")
    body, _, code = out.rpartition("\n")
    return (int(code) if code.isdigit() else 0), body


def check(name, cond, detail=""):
    results.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}  {detail if not cond else ''}")


def users():
    return json.loads((STATE / "users.json").read_text())


def report_payload(net="cellular"):
    return json.dumps({"latency": {"median": 85, "p95": 140, "samples": 15, "failures": 0},
                       "download_mbps": 20.0, "upload_mbps": 5.0,
                       "stability": {"duration_s": 40, "attempts": 40, "ok": 40, "loss_pct": 0},
                       "network_type_user": net,
                       "client": {"ua": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X)", "os": "iOS 18.1",
                                  "browser": "Safari", "tz": "Asia/Tehran"},
                       "started_at": "2026-12-02T10:00:00Z", "finished_at": "2026-12-02T10:01:00Z",
                       "browsing_history": ["must-be-dropped"]})


SUB = "https://45.90.0.1:2083"   # production: https://<cdn-host>:2083 via Cloudflare
SUB_ARGS = ("-k", "-A", "HiddifyNext/2.5.7 (ios) like ClashMeta v2ray sing-box")


def subscription():
    import base64
    u = users()
    code, body = curl(f"{SUB}/s/{u['mom']['sub_token']}", extra=SUB_ARGS)
    links = base64.b64decode(body).decode().split() if code == 200 else []
    want = (STATE / "out" / "users" / "mom" / "2-config-import.txt").read_text().split()
    check("subscription: app gets mom's full config list", links == want, f"{code} {len(links)}")
    check("subscription: includes Hysteria2 and all servers' links", any(l.startswith("hysteria2://") for l in links))
    code, page = curl(f"{SUB}/s/{u['mom']['sub_token']}",
                      extra=("-k", "-A", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) Safari",
                             "-H", "Accept: text/html"))
    check("subscription: browser gets one-tap page", code == 200 and "hiddify://import/" in page
          and u["mom"]["diag_token"] in page and "vless://" not in page, str(code))
    code, _ = curl(f"{SUB}/s/{'A' * 24}", extra=SUB_ARGS)
    check("subscription: unknown token refused", code == 404)
    code, _ = curl(f"{SUB}/s/{u['dad']['sub_token']}", extra=SUB_ARGS)
    check("subscription: each person has their own link", code == 200)


def wait_ready():
    for _ in range(30):
        if curl(f"{DIAG}/healthz", via="mom-vision", timeout=3)[0] == 200:
            return
        time.sleep(0.5)


def phase1():
    wait_ready()
    u = users()
    tok_mom = u["mom"]["diag_token"]
    for via, transport in (("mom-vision", "reality-tcp"), ("mom-xhttp", "reality-xhttp"), ("mom-cdn", "cdn-xhttp"),
                           ("mom-hy2", "hysteria2")):
        code, body = curl("http://45.91.0.2/", via=via)
        check(f"{via}: internet reachable through tunnel", code == 200 and "internet-ok" in body, f"{code} {body[:80]}")
        code, body = curl(f"{DIAG}/healthz", via=via)
        check(f"{via}: diag endpoint identifies transport", code == 200 and transport in body, body)
        code, body = curl(f"{DIAG}/t/{tok_mom}", via=via)
        check(f"{via}: personal test page served", code == 200 and "تست" in body and transport in body, str(code))
        code, body = curl(f"{DIAG}/api/report/{tok_mom}", via=via, data=report_payload())
        check(f"{via}: field report accepted", code == 200 and '"ok": true' in body, body)
        code, _ = curl(f"{DIAG}/api/down?bytes=5000000", via=via, timeout=20)
        check(f"{via}: 5 MB download through tunnel", code == 200)
        code, _ = curl(f"{DIAG}/api/up", via=via, data=b"x" * 2_000_000, timeout=20)
        check(f"{via}: 2 MB upload through tunnel", code == 200)
        # isolation: server-local services must be unreachable from the tunnel
        code, _ = curl("http://127.0.0.1:7777/", via=via, timeout=5)
        check(f"{via}: server loopback blocked", code != 200, str(code))
        code, _ = curl("http://45.90.0.1:7777/", via=via, timeout=5)
        check(f"{via}: server's own public IP blocked", code != 200, str(code))
        code, _ = curl("http://10.66.1.1:7777/", via=via, timeout=5)
        check(f"{via}: private ranges blocked", code != 200, str(code))
    code, _ = curl(f"{DIAG}/t/not-a-valid-token-123", via="mom-vision")
    check("invalid diag token rejected", code == 404)
    code, _ = curl(f"{DIAG}/healthz", via="dad-vision")
    check("second user (dad) connects independently", code == 200)
    code, _ = curl(f"{DIAG}/healthz", via="dad-hy2")
    check("dad connects over Hysteria2 with his own password", code == 200)

    # AmneziaWG
    code, body = curl("http://45.91.0.2/", timeout=10)
    check("awg: internet reachable through tunnel (NAT)", code == 200 and "internet-ok" in body, f"{code}")
    code, body = curl(f"{DIAG}/healthz")
    check("awg: diag endpoint via DNAT identifies transport", code == 200 and "awg" in body, body)
    code, body = curl(f"{DIAG}/api/report/{tok_mom}", data=report_payload("wifi"))
    check("awg: field report accepted", code == 200, body)
    code, _ = curl("http://10.66.1.1:7777/", timeout=5)
    check("awg: server services not reachable from tunnel", code != 200, str(code))
    code, _ = curl(f"http://10.66.1.1:8090/healthz", timeout=5)
    check("awg: only the diag port is open on the tunnel address", code == 200)
    import socket
    try:
        socket.create_connection(("45.90.0.1", 443), timeout=3).close()
        direct = True
    except OSError:
        direct = False
    check("client still reaches server endpoint directly", direct)


def limits():
    # Device 1 keeps a long-lived connection open (like a phone with Hiddify connected), so the
    # limiter sees it. Device 2 may get one request through before the limiter notices it;
    # within a few cycles it must be refused while device 1 keeps working.
    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
    hold = subprocess.Popen(["curl", "-s", "-o", "/dev/null", "--limit-rate", "100k", "-x",
                             f"socks5h://127.0.0.1:{VIA['mom-vision']}", f"{DIAG}/api/down?bytes=20000000"], env=env)
    time.sleep(6)
    # device 2 also has Hiddify running (an open connection), then keeps trying new requests
    hold2 = subprocess.Popen(["ip", "netns", "exec", "rc-cli2", "curl", "-s", "-o", "/dev/null", "--limit-rate",
                              "100k", "-x", f"socks5h://127.0.0.1:{VIA['mom-device2']}",
                              f"{DIAG}/api/down?bytes=20000000"], env=env)
    time.sleep(1)
    refused = False
    for _ in range(15):
        code, _ = curl("http://45.91.0.2/", via="mom-device2", timeout=5)
        if code != 200:
            refused = True
            break
        time.sleep(2)
    check("device limit: second device of mom is refused", refused)
    code, _ = curl("http://45.91.0.2/", via="mom-vision")
    check("device limit: mom's first device keeps working", code == 200, str(code))
    code, _ = curl("http://45.91.0.2/", via="dad-vision")
    check("device limit: other users unaffected", code == 200, str(code))
    st = json.loads((WORK / "agentstate" / "devices.json").read_text())
    check("device limit: counts recorded", st["users"].get("mom", {}).get("refused", 0) >= 1, json.dumps(st))
    check("device limit: no IPs persisted", "45.90.0" not in json.dumps(st))
    hold.terminate()
    hold2.terminate()


def phase2():
    for _ in range(30):
        if curl(f"{DIAG}/healthz", via="mom-vision", timeout=3)[0] == 200:
            break
        time.sleep(0.5)
    code, _ = curl("http://45.91.0.2/", via="mom-vision")
    check("after revoke: mom (vision) still works", code == 200)
    code, _ = curl("http://45.91.0.2/", via="mom-xhttp")
    check("after revoke: mom (xhttp) still works", code == 200)
    code, _ = curl("http://45.91.0.2/", timeout=8)
    check("after revoke: mom (awg) still works without reconnect", code == 200)
    code, _ = curl("http://45.91.0.2/", via="dad-vision", timeout=6)
    check("after revoke: dad (vision) is refused", code != 200, str(code))
    code, _ = curl("http://45.91.0.2/", via="dad-xhttp", timeout=6)
    check("after revoke: dad (xhttp) is refused", code != 200, str(code))
    code, _ = curl("http://45.91.0.2/", via="dad-cdn", timeout=6)
    check("after revoke: dad (CDN) is refused", code != 200, str(code))
    code, _ = curl("http://45.91.0.2/", via="mom-cdn", timeout=8)
    check("after revoke: mom (CDN) still works", code == 200, str(code))
    code, _ = curl("http://45.91.0.2/", via="dad-hy2", timeout=6)
    check("after revoke: dad (Hysteria2) is refused", code != 200, str(code))
    # QUIC: the client notices the restarted server only after its idle timeout, then reconnects by itself
    t0 = time.time()
    while True:
        code, _ = curl("http://45.91.0.2/", via="mom-hy2", timeout=8)
        if code == 200 or time.time() - t0 > 60:
            break
    check("after revoke: mom (Hysteria2) reconnects by itself", code == 200, str(code))
    print(f"        (Hysteria2 back after {time.time() - t0:.0f}s)")
    code, _ = curl(f"{SUB}/s/" + users()["dad"]["sub_token"], timeout=6, extra=SUB_ARGS)
    check("after revoke: dad's subscription link is gone", code == 404, str(code))
    tok_dad = users()["dad"]["diag_token"]
    code, _ = curl(f"{DIAG}/t/{tok_dad}", via="mom-vision")
    check("after revoke: dad's diag token invalid", code == 404)


def agent():
    chk = json.loads((WORK / "check.json").read_text())
    ex = json.loads((WORK / "export.json").read_text())
    st = ex["status"]
    by = {c["id"]: c for c in st["checks"]}
    for cid in ("dns_resolve", "reality_target_reachable",
                "reality_tcp_selfprobe", "reality_xhttp_selfprobe", "cdn_origin_selfprobe",
                "xray_port", "awg_interface", "awg_port", "hysteria2_selfprobe", "subscription_listener",
                "awg_peers", "firewall", "diag_reality-tcp", "diag_awg"):
        check(f"agent check {cid}", by.get(cid, {}).get("ok"), json.dumps(by.get(cid)))
    check("agent overall not FAIL", chk["overall"] != "FAIL", json.dumps(chk))
    reps = ex["reports"]
    check("field reports stored (4 scripted + 1 from page logic)", len(reps) >= 4, str(len(reps)))
    check("reports attributed to correct user", all(r["user"] == "mom" for r in reps))
    check("reports carry server-side transport",
          {"reality-tcp", "reality-xhttp", "cdn-xhttp", "awg", "hysteria2"} <= {r["transport"] for r in reps})
    cdnrep = next(r for r in reps if r["transport"] == "cdn-xhttp")
    check("CDN report does not claim an operator", cdnrep["client_network"] is None and "CDN" in cdnrep.get("note", ""))
    awg = next(r for r in reps if r["transport"] == "awg")
    check("awg report identity cross-check", awg.get("tunnel_identity_match") is True)
    check("unknown fields dropped (no browsing data)", "must-be-dropped" not in json.dumps(ex))
    check("reports labelled as client-device measurements",
          all(r["measured_from"] == "client-device-through-tunnel" for r in reps))
    check("no client IPs stored", "45.90.0.2" not in json.dumps(ex))
    act = ex["activity"]
    check("activity: mom seen on xray", (act.get("mom", {}).get("xray") or {}).get("last_seen"))
    check("activity: mom seen on awg", (act.get("mom", {}).get("awg") or {}).get("last_seen"))
    u = ex.get("usage") or {}
    today = ((u.get("periods") or {}).get("today") or {}).get("users", {})
    mom = today.get("mom", {})
    check("usage: mom's download counted today (speed tests ran through the tunnel)",
          mom.get("down", 0) > 5_000_000, json.dumps(mom))
    check("usage: mom's upload counted", mom.get("up", 0) > 1_000_000, json.dumps(mom))
    check("usage: per-protocol totals include hysteria2 and awg",
          {"hy2", "awg"} <= set(u.get("protocols_30d", {})), json.dumps(list(u.get("protocols_30d", {}))))
    live = u.get("live") or {}
    sy = live.get("system") or {}
    check("usage: live server load present", "cpu_pct" in sy and "mem_used_pct" in sy, json.dumps(sy))
    check("usage: probe user never counted", "probe" not in today)
    check("usage: stores no IPs", "45.90.0.2" not in json.dumps(u) and "45.92.0.2" not in json.dumps(u))


if __name__ == "__main__":
    {"phase1": phase1, "phase2": phase2, "agent": agent, "limits": limits,
     "subscription": subscription}[sys.argv[1]]()
    failed = [n for n, ok in results if not ok]
    print(f"  -> {len(results) - len(failed)}/{len(results)} passed")
    sys.exit(1 if failed else 0)
