# Architecture

## Goals and constraints

- 10 to 15 known users, each with independent credentials that can be revoked one by one.
- The networks to survive are restrictive and unreliable: DPI, IP blocking, protocol fingerprinting, UDP throttling and periodic whitelisting.
- End users have no technical skills. Onboarding is: install the app, paste, allow the VPN, tap Connect.
- EUR 20 per month at most. There are no managed services, no paid add-ons and no subscriptions apart from the two VPS.
- Collect as little data as possible: no browsing history, no stored client IPs.

## Components

```
repo/
├─ vpnctl/            admin CLI (runs on the admin's computer)
│   state.py          source of truth: ~/.vpnctl/{config,servers,users}.json (0600)
│   ops.py            add/revoke/rotate users, add/replace/rotate servers
│   render.py         renders xray.json, awg0.conf, agent.json, server.env, client links/confs
│   profiles.py       per-user onboarding package (Persian messages, import text, QR, AWG files)
│   remote.py         SSH deploy (bundle → /opt/vpn-deploy → install.sh), export, reality-scan
│   dashboard.py      static HTML dashboard from pulled data (nothing exposed on servers)
│   backup.py         age-encrypted state backups, verify, restore
├─ server/
│   install.sh        idempotent installer: bootstrap|xray|awg|firewall|agent|apply|snapshot
│   lib/nftables.conf.tmpl
│   systemd/          hardened units + timers
│   agent/vpn_agent.py + diag_page.html   diagnostics endpoint, checks, alerts, reports
└─ tests/             unit + netns end-to-end
```

## Connection methods (per server)

| Config shown in Hiddify | Protocol | Port | Why it exists |
|---|---|---|---|
| `S1-Main`, `S2-Main` | VLESS + REALITY + Vision (raw TCP) | 443/tcp | Best performance. The TLS handshake is indistinguishable from the camouflage site, and probes see the real camouflage site. |
| `S1-Backup`, `S2-Backup` | VLESS + REALITY + XHTTP | 443/tcp (fallback from the same inbound) | A different traffic shape (HTTP/2 request streams). It helps where long-lived TLS flows to one IP get throttled. |
| `S1-H2`, `S2-H2` | Hysteria2 (QUIC) + Salamander obfuscation, per-user password | 443/udp | Built for lossy, high-latency mobile links: losing a packet does not stall everything behind it the way it does in a TCP tunnel, so voice and video calls hold up better. Salamander scrambles the QUIC packets so they do not look like Hysteria. Self-signed certificate (`/etc/xray/hy2.crt`); clients skip verification, and the per-user password is the authentication. |
| `S1-CDN` (optional, see [CDN.md](CDN.md)) | VLESS + XHTTP + TLS **through Cloudflare** | 2053/tcp, Cloudflare IPs only | Survives blocking of the server IP: the phone only talks to shared Cloudflare addresses. |
| `awg-S1.conf`, `awg-S2.conf` | AmneziaWG 2.0 | random 20000–59999/udp | Fully independent of TCP/TLS. Junk packets, padded handshakes (S1–S4), randomised headers (H1–H4) and a CPS signature packet (I1) remove the WireGuard fingerprint. |

### Subscription link (auto-updating profile)

With a CDN hostname configured, every person also gets one personal link,
`https://<cdn-host>:2083/s/<token>`, served by the agent through Cloudflare (the firewall admits only Cloudflare on 2083):

- **In Hiddify** (and other VPN apps, detected by User-Agent) it returns the person's full config list, with `profile-update-interval: 6`. Hiddify re-fetches it on its own, so new servers or protocols reach the phone without re-importing.
- **In a browser** it returns a Persian page with two big buttons: *Add to Hiddify* (`hiddify://import/...`) and *Test connection* (the personal diagnostic link). The page never contains the configs themselves.
- `user rotate` changes the token (the old link returns 404), and `user revoke` removes it. Nothing is logged; the rate limit is kept in memory only.

A single paste gives Hiddify all REALITY and Hysteria2 configs. Hiddify tests them and connects through the fastest one that works, so if one server or transport is blocked, it uses another without the user doing anything.

AmneziaWG is kept as a separate profile that is sent only when needed. Mixing a WireGuard-type config into the same import is not reliably supported by every client version, and the separate profile keeps the first onboarding to a single paste.

### Why XHTTP shares port 443

The REALITY inbound authenticates the client first. A VLESS request that is not Vision falls back over a unix socket (`/run/xray/xhttp.sock`) to the XHTTP inbound. The server therefore exposes exactly one TCP port, 443, which behaves like the camouflage website to anyone without keys. This setup is covered by the e2e test.

### Pinned versions

- **Xray-core v26.11.9** on servers. `minClientVer` is deliberately left unset: when it is set, newer Xray servers reject sing-box/mihomo-based clients (Xray-core issue #6477). The e2e test runs **sing-box 1.14.7**, the core family Hiddify uses, against this exact server version.
- **AmneziaWG 2.0** parameters only (no 3.x `HeaderProtectionKey`), because stable Hiddify (≥ 5.5.5) imports AWG 2.0 but drops 3.1 header protection.

## Diagnostic endpoint (field validation)

- Address `http://203.0.113.10/t/<personal-token>`. 203.0.113.0/24 is the TEST-NET-3 range, which is never routed on the internet, so the page **only loads through the tunnel**. The page loading at all proves that the tunnel works.
- Xray routes that IP to local listeners: 127.0.0.1:8088 for Vision and :8089 for XHTTP. For AmneziaWG, nftables DNATs it to `10.66.N.1:8090`. The server therefore knows which method the phone is using.
- The page asks one question (mobile data, Wi-Fi or "don't know"). It then measures latency (15 samples, median/p95/jitter), download (adaptive, up to 8 MB), upload (up to 4 MB) and stability (40 s at 1 request/s, loss and longest gap), and posts a report. The OS version comes from the user agent.
- When a report arrives, the server looks up the **operator ASN** of the client's IP: from Xray's online-IP API for REALITY, or from the AWG peer endpoint. It stores only the ASN number, name and country, never the IP. This is how a report proves it came from MCI (AS197207) rather than from Wi-Fi or another network.
- Every report is labelled `measured_from: client-device-through-tunnel`. Server-side checks are labelled `server-local` or `eu-synthetic`. The dashboard shows them in separate sections and states plainly that only field reports say anything about the target network.

## Monitoring

| What | Where | Frequency |
|---|---|---|
| Xray and AWG service state, ports, peer count, firewall loaded, disk/mem/load, time sync | each server (`vpn-agent check`) | 5 min |
| REALITY **self-probe** (Vision + XHTTP): full handshake, VLESS auth and routing to the diag endpoint | each server, against itself | 5 min |
| REALITY **peer probe**: S1 → S2 and S2 → S1 over the internet | each server | 5 min (labelled EU-synthetic) |
| Per-user "last seen": traffic counters and AWG handshakes, without destinations | each server | 5 min |
| Alerts: an alert fires after 2 consecutive failures, a recovery alert follows, and every new field report is sent | Telegram / ntfy / webhook | on event |
| Daily summary | each server | daily |
| Dashboard: field reports, users, servers, 24 h availability bars | admin computer (`vpnctl dashboard`) | on demand |

## Data model (admin state)

`servers.json` holds, per server: host IP, the REALITY key pair, short IDs, SNI/target, the XHTTP path, the AWG server key and obfuscation parameters, the AWG port and subnet `10.66.<index>.0/24`, the probe UUID, cost and reboot slot.

`users.json` holds, per user: a UUID (the same on all servers), a diagnostic token, and per-server AWG keys, PSK and tunnel IP. A user has a status of active or revoked. Revoked users stay in the state so their names and IPs are not reused by accident.

## Change flow

```
vpnctl user add/revoke/rotate ─▶ state updated ─▶ render all configs ─▶ SSH bundle to each server
   ─▶ install.sh apply: xray -test → atomic replace → restart xray (≈1 s);
      awg syncconf (existing AWG sessions keep running); agent reloads tokens automatically
```
