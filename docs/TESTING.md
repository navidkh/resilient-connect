# Testing and validation

There are three separate levels of evidence. **They are never interchangeable.**

| Level | What it proves | What it does NOT prove |
|---|---|---|
| 1. Automated tests (lab) | Code, configs, protocols, firewall and revocation all work together with the real binaries | Anything about real networks |
| 2. EU synthetic checks (running servers) | The servers work and are reachable from Europe | Reachability from Iran or from MCI |
| 3. **Field reports** from the user's device | That the system works **on the network the report came from**, identified by operator ASN | Other operators, other times or other cities |

## 1. Automated tests

```bash
pip install -e ".[test]" && python -m pytest -q             # 225 unit tests, < 1 s
sudo tools/fetch-test-binaries.sh                            # once: xray, sing-box, amneziawg-go, awg
sudo bash tests/e2e/run_e2e.sh                               # ≈ 2 min
```

The e2e test builds the following in Linux network namespaces: a "phone", a "VPS" and an "internet" with a website and a TLS 1.3 camouflage target. Every config is rendered by `vpnctl`, the firewall comes from `install.sh render-nft`, and client configs are parsed **from the same `vless://` links the user imports**. It verifies:

- REALITY + Vision with **sing-box** (Hiddify's core) and REALITY + XHTTP via the port-443 fallback with Xray: internet access, 5 MB download and 2 MB upload.
- AmneziaWG 2.0 (amneziawg-go server and client) with NAT and DNAT to the diagnostics page.
- Isolation: tunnel users can't reach server loopback, the server's public IP, private ranges or other services on the server.
- The diagnostic page over all 3 transports. Reports are stored with the correct user and transport, the AWG identity cross-check passes, unknown fields are dropped, and no client IP is stored.
- The **real browser JavaScript** of the diagnostic page, run under Node with a DOM shim through the tunnel: latency, download, upload, 40 s stability, OS parsing, report submission and success UI.
- Agent health checks: REALITY self-probes (Vision and XHTTP), ports, AWG peers and firewall.
- Revocation: after `user revoke` + apply, the revoked user is refused on every transport, their diag token is invalid, and the remaining user's AWG session keeps working **without reconnecting**.
- The dashboard renders from exported data.

CI (`.github/workflows/ci.yml`) runs everything on each push, plus weekly to catch upstream client/server incompatibilities.

Not covered by automation: the real Hiddify iOS app (UI, clipboard import, iOS VPN permission), real mobile networks, and Ubuntu package installation on a real VPS. These are covered by the steps below.

## 2. After deploying to real servers (EU)

```bash
vpnctl status --refresh       # every check OK, incl. peer_*_reality (EU synthetic)
```

Then do an **admin device test**: create a user for yourself (`vpnctl user add navid-test`), import it on your own iPhone, connect over Swedish mobile data, and open your test link. The report shows a Swedish ASN. It validates the app, the import path and the iOS permission flow, **but not Iran**.

## 3. Field-validation protocol (target network: MCI, iPhone)

The target network can't be tested automatically from here. Only the user's phone can produce this evidence. The process is designed so that the user does one extra tap after connecting.

**Preparation (admin)**

1. Run `vpnctl user add <label>` and open `onboarding.html`.
2. Agree on a time with the user. Ask them to use **mobile data (Wi-Fi off)** for the test.

**User actions** (the guide is in Persian: `docs/guides/iphone-fa.md`)

1. Install Hiddify and paste message 2 (Add from clipboard).
2. Tap Connect, then Allow.
3. Tap the link in message 3. Answer "اینترنت سیم‌کارت" (mobile data) and wait one minute.
4. If anything fails, send one screenshot.

**What you get:** a Telegram/ntfy alert, plus a row in the dashboard under *Field tests from real client devices*. Each row includes:

- server and method used (e.g. `s1 / reality-tcp`), latency median/p95, download/upload Mbit/s, loss % and longest gap
- **Network: operator name + ASN + country.** It is looked up from the connection itself, not from the user's answer. MCI is **AS197207**; for reference, Irancell is AS44244 and RighTel AS57218.
- the network type the user selected (mobile/Wi-Fi), iOS version, and timestamps

**Acceptance criteria for "works on MCI"**

- At least 3 reports with ASN 197207 and verdict GOOD or FAIR,
- on at least 2 different days, including one evening peak (20:00–23:00 Tehran time),
- with at least one report via each server. To test the other server deliberately, the user taps it in Hiddify's list.

**Recording results:** the dashboard keeps everything. Copy the summary into the project notes, e.g. "MCI validated on <dates>: S1 Vision GOOD 140 ms / 8 Mbit/s ...".

**If it fails on MCI:**

| Symptom | Diagnosis | Next step |
|---|---|---|
| Hiddify won't connect and "last seen" for the user never updates | Traffic doesn't reach the server: IP or SNI blocked, or TLS fingerprinted | OPERATIONS.md → blocking response steps 2–4 (SNI, then AWG, then new IP) |
| Hiddify shows connected but the test page doesn't load, while "last seen" updates | Tunnel is up but the routing or DNS inside it fails | Check the Hiddify region setting (it should be Iran), try `S*-Backup`, and get a screenshot |
| Report arrives but is POOR (high loss) | Throttling or a bad route | Compare S1 and S2, Vision and XHTTP. Try AWG. Schedule a test at a different time. |
| Report ASN isn't MCI | The user was on Wi-Fi or another SIM | Ask them to turn Wi-Fi off and repeat |
| Nothing works anywhere and other Iranian sites also fail | National shutdown or whitelist mode | Not fixable by configuration. Wait. |

**Never** describe the system as working on MCI until the acceptance criteria above are met by field reports.
