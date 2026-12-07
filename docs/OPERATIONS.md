# Operations runbook

## Daily and weekly

- **Daily:** read the Telegram or ntfy daily report: availability, active users and field tests.
- **Weekly:** run `vpnctl dashboard --refresh` and `vpnctl backup create`, and move the backup off the laptop (see BACKUP-RECOVERY.md).
- **Monthly:** run `vpnctl cost` and compare it with the provider invoices.

## Users

| Task | Command | Effect |
|---|---|---|
| Add a user | `vpnctl user add <name>` | New UUID, AWG keys on every server and a diagnostic token. Pushed everywhere. The onboarding package is written. |
| Revoke | `vpnctl user revoke <name>` | Removed from Xray, AWG and diagnostic tokens on all servers within seconds. Other users keep their connections. |
| Lost phone or leaked profile | `vpnctl user rotate <name>` | New credentials; the old ones stop working immediately. Re-send the onboarding messages. |
| Re-create the package | `vpnctl user profile <name>` | Rewrites `~/.vpnctl/out/users/<name>/` |
| List | `vpnctl user list` | |

Use short labels without personal data for names, such as `mom` or `u07`. The `--note` field is for you only.

## Reading alerts

| Alert | Meaning | First action |
|---|---|---|
| `PROBLEM xray_service` / `xray_port` | Xray is down | `vpnctl deploy <s> --step apply`. If that fails, SSH in and run `journalctl -u xray -n 50`. Note that Xray logging is off, so set `loglevel` temporarily if needed. |
| `PROBLEM reality_tcp_selfprobe` | REALITY fails even locally | This is usually the camouflage target: the target's TLS changed or is unreachable from the server. Run `vpnctl reality-scan <s>` and set another SNI. |
| `PROBLEM peer_s2_reality` (only from s1) | S2 isn't reachable from S1 over the internet | This is a provider or network outage at S2. Check the provider status page. Users fall back to S1 automatically. |
| `PROBLEM awg_*` | AmneziaWG interface or port is down | `vpnctl deploy <s> --step awg`, then `--step apply`. |
| `PROBLEM firewall` | nftables isn't loaded | `vpnctl deploy <s> --step firewall` |
| `PROBLEM disk/memory/load` | Resources are short | Check for runaway usage. Traffic per user is in the dashboard. |
| `Field test from 'x' ... POOR/FAILED` | A real device is having trouble | See "Blocking response" below. |

Each check alerts once after 2 consecutive failures (about 10 min) and again when it recovers.

## Blocking response (target network)

Signs: users report that it doesn't work, field reports turn POOR, or the dashboard's "last seen" stops updating for users on the target network while server checks stay OK.

Work through these in order, cheapest first. After each step, ask one user to run the test link again.

1. **Check which configs still work.** The `transport` field in field reports shows which config Hiddify chose. If `S1-Main` stopped working but `S2-*` work, Hiddify is already handling it.
2. **Change the camouflage SNI.** Run `vpnctl reality-scan s1`, then `vpnctl server set-sni s1 <domain>`, `vpnctl push`, and re-send message 2 (config) to every user.
3. **Use the CDN route** if it isn't on yet ([CDN.md](CDN.md)). If the CDN config works while the direct ones don't, the server IP is blocked. Users keep working through `S*-CDN` while you replace the IP.
4. **Turn on AmneziaWG** for affected users: send them `awg-S1.conf` / `awg-S2.conf`. This tests whether TCP/TLS to the IP is filtered while UDP works.
5. **Change the IP address.** Order a replacement server (approval needed, ideally IONOS ≈ €2 per month). Then run `vpnctl server replace s1 --host <new IP>`, `vpnctl deploy s1`, re-send profiles, and cancel the old VPS.
6. **Rotate the server keys** if you suspect the configs leaked: `vpnctl server rotate-keys s1`, `vpnctl push`, and re-send profiles.
7. **Change provider** if a whole ASN appears to be blocked.

During a national shutdown or whitelist-only period, no VPN can work, and the reports simply stop. This is not a fault in the system. Wait, and don't rotate everything.

## Upgrades

- **OS security updates** install automatically. Automatic reboots happen in staggered windows (s1 03:10, s2 04:40 UTC), so both servers are never down at the same time.
- **Xray:** change `defaults.xray_version` for new servers, or `servers.json → xray.version` for existing ones, then run `vpnctl deploy <s> --step xray`, `vpnctl deploy <s> --step apply` and `vpnctl status --refresh`. Before upgrading, run the e2e test locally with the new version (`XRAY_VERSION=vX tools/fetch-test-binaries.sh`) and confirm that the sing-box client still passes. Do one server at a time.
- **AmneziaWG** updates through the PPA with unattended upgrades.
- **The agent and installer** update with every `vpnctl push`, which uploads the current repo version.

## Useful one-liners (on a server, as ops)

```bash
sudo /opt/vpn-deploy/install.sh selftest           # run all checks now
sudo python3 /opt/vpn-agent/vpn_agent.py probe     # one REALITY self-probe
sudo awg show awg0 latest-handshakes               # AWG sessions (public keys + timestamps)
sudo xray api statsquery --server=127.0.0.1:10085 -pattern 'user>>>'   # per-user byte counters
sudo nft list ruleset
```

## Admin web UI (Tailscale-only)

A mobile-friendly UI that lets you add, revoke and rotate users, share onboarding messages straight to WhatsApp or Telegram, show QR codes, run checks and read field tests.

```bash
sudo -i; cd ~/resilient-connect && . .venv/bin/activate
tools/install-ui.sh        # installs Tailscale (free plan), asks you to approve the server once, prints the URL
```

- **Address:** `https://vpn-admin.<your-tailnet>.ts.net:8443`. It is reachable only from devices signed into your Tailscale account.
- **How it's exposed:** the UI binds to `127.0.0.1:8787`, and `tailscale serve` publishes it inside the tailnet with HTTPS (not Funnel, so it is never public).
- **Who can use it:** only the Tailscale login(s) in `ui.allowed_logins`, checked through the `Tailscale-User-Login` header. Actions are POST requests with CSRF protection.
- **Firewall:** Tailscale runs with `--netfilter-mode=off`, so the project's nftables rules stay in charge.

## Usage page (admin UI → Usage)

- **Right now:** download/upload speed (15-second average), people using it, and per server CPU, memory,
  disk, network in/out, load and uptime. It refreshes every 15 s only while the page is open, with one small
  SSH command per server, so there is no measurable load on the server.
- **Traffic:** today, this week, this month and the last 30 days, per person (download, upload, speed now) and in total;
  a 31-day bar chart; and per person a 31-day chart under *Usage* on their page.
- **Which connections carry the traffic** (Main, H2, Backup, CDN, AmneziaWG). If one suddenly drops to zero while the
  others grow, it is probably being blocked.
- **Key numbers:** availability over 7 and 30 days, active people, cost per person, cost per GB, and the median delay and loss from phone tests.
- **Reports:** the daily report (if an alert channel is configured) now includes yesterday's traffic. On Mondays it
  adds last week, and on the 1st it adds last month.

What is stored (on the server, `/var/lib/vpn-agent/agent.db`): per person **one row per day** with bytes up/down;
totals and per-connection-type bytes per hour; server load every 5 minutes (kept 35 days). There are no destinations,
no IP addresses and no per-person hourly detail. Days follow `ui.timezone` (default Europe/Stockholm; change with
`vpnctl config set ui.timezone Asia/Tehran` and then `vpnctl push`).

## One-link onboarding and video calls

Once the CDN hostname is set, a person's page in the admin UI shows **one message**: a short Persian note that ends with their personal link.
The link page has App Store / Google Play buttons for Hiddify, then **Add to Hiddify**, then **Test connection**. To test again later, they just open the same link.
Hiddify refreshes the config list every 6 hours, so protocol changes need no action from them.

Existing users who imported the old pasted text: send them the two new messages once. The new profile becomes the active one, and the old one can stay or be deleted.

Hysteria2 (`S1-H2`) runs on UDP 443 and is the best option for calls on lossy mobile data.
Hiddify picks among the configs automatically, so nobody needs to choose. If MCI blocks UDP, the TCP configs keep working.
After a `vpnctl push` (which restarts Xray), Hysteria2 clients reconnect by themselves within about 30 seconds. In the lab test it took 23 s.

## Device limits

Limit how many devices may use one person's connection **at the same time**:

```bash
vpnctl user limit mom 2      # at most 2 devices at once
vpnctl user limit mom 0      # no limit (default)
```
You can also set it in the admin UI: open the person, then **Devices**.

How it works:
- **First come, first served.** A device that's already connected keeps its slot. An extra device is refused, and you get an alert. When a device disconnects, its slot is freed after about 2 minutes.
- **What counts as a device:** each different internet address with an active connection. Two phones on the same home Wi-Fi share one address, so they count as **one** device. A phone switching between Wi-Fi and mobile data keeps its slot during the 2-minute grace period.
- **Only the blocked person is affected:** the refusal applies to that person's account only, never to other people who happen to share the same address. That matters on mobile networks, where many customers share one address.
- **Not counted:** the CDN route (the server only sees Cloudflare there) and AmneziaWG (one AmneziaWG file can only run on one device at a time anyway).
- **Privacy:** only counts are stored (`connected`, `refused`). IP addresses stay in memory only.
