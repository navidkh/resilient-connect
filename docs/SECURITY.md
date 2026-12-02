# Security and privacy

## Threat model

| Threat | Mitigation |
|---|---|
| Network censor (DPI, active probing, IP and ASN blocking) | REALITY serves the real camouflage site to unauthenticated probes. Vision removes TLS-in-TLS patterns. XHTTP gives a second traffic shape. AWG 2.0 removes the WireGuard fingerprint. Two providers and countries. Quick SNI, IP and key rotation. |
| A user's credentials leak (screenshot, shared phone) | Every user has their own UUID, AWG keys, PSK and diag token. `user rotate` or `user revoke` takes effect on all servers within seconds. |
| Abuse through the servers | BitTorrent and outbound SMTP (25/465/587) are blocked. Tunnel users can't reach private ranges, the server's loopback, the server's own public IP or each other (the e2e test verifies this). |
| Server compromise via management plane | SSH keys only, no root login, `AllowUsers ops`, rate-limited SSH, default-deny nftables. **There is no web admin panel.** The dashboard is built on the admin's computer over SSH. The Xray API listens only on 127.0.0.1. |
| Compromised server software supply chain | Xray is pinned to a version and checked against the release SHA-256 digest (`XRAY_SHA256` can pin it independently). AmneziaWG comes from the signed Launchpad PPA. Only the Ubuntu archive and these two sources are used. |
| Admin laptop loss | The state is in `~/.vpnctl` (0700/0600). Use full-disk encryption. Backups are encrypted with `age` and the identity key is kept offline. Recovery is to restore the backup and run `vpnctl server rotate-keys` + `user rotate` if theft is suspected. |
| Secrets in GitHub | All secrets live outside the repo. `.gitignore` blocks state, generated configs, backups and keys. A unit test scans every tracked file for private keys, age identities and bot tokens. |

## What is (and isn't) recorded

| Data | Stored? | Where / retention |
|---|---|---|
| Websites, domains, URLs, DNS queries | **Never.** The Xray access log is off, `loglevel: none`, `dnsLog: false`. AWG has no logging. | — |
| Client IP addresses | **Not stored.** They are used for seconds to look up the operator ASN when a field report arrives, then discarded. The e2e test checks that the client IP is absent from the exports. | — |
| Per-user byte counters and last-seen time | Yes (for operations) | server `agent.db` |
| Field test results (latency, speeds, OS version, user-stated network type, operator ASN/name/country) | Yes | server `agent.db`, and the admin dashboard |
| Health check history | 30 days | server `agent.db` |
| System journal | 7 days, at most 200 MB | journald |
| User identity | Only the label you choose (e.g. `mom`). No names, phone numbers or emails. | admin state |

Report fields are **whitelisted** server-side, so anything else a client sends is dropped. The diagnostic HTTP server keeps no request log.

To switch off ASN lookups: `vpnctl config set privacy.asn_lookup false` and then `vpnctl push`. Field reports then can't prove which operator they came from.

## Hardening summary

- **SSH:** keys only, `PermitRootLogin no`, `MaxAuthTries 3`, no agent or X11 forwarding, local forwarding only.
- **Kernel:** BBR+fq, `rp_filter` loose (needed for the tunnel), redirects off, `kptr_restrict` and `dmesg_restrict` on.
- **Xray:** dedicated `xray` user, `CAP_NET_BIND_SERVICE` only, `ProtectSystem=strict`, `MemoryDenyWriteExecute`, `NoNewPrivileges`, read-only config, stdout discarded.
- **Firewall** (nftables, default drop): open ports are SSH, 443/tcp and AWG/udp. On the tunnel interface only the diagnostic port is reachable. Forwarding is limited to tunnel → WAN, with private destinations and SMTP blocked. MSS is clamped.
- **Updates:** unattended security upgrades with staggered reboot windows.
- **The diagnostic agent** runs as root, because it needs `awg show` to look up the endpoint. It is sandboxed with `ProtectSystem=strict`, can only write its state directory, and is reachable only from inside the tunnel.

## Credentials inventory

| Secret | Location | Rotation |
|---|---|---|
| REALITY private key, short IDs, XHTTP path | admin state + server `/etc/xray/config.json` (root:xray 640) | `vpnctl server rotate-keys` |
| AWG server key, obfuscation params | admin state + server `/etc/amnezia/amneziawg/awg0.conf` (600) | `vpnctl server rotate-keys` |
| Per-user UUID, AWG keys, PSK, diag token | admin state, server configs, the user's phone | `vpnctl user rotate` |
| Admin SSH key | admin computer | replace the key file, then `vpnctl deploy <s> --step bootstrap` |
| Alert bot token | admin state + server `agent.json` (600) | regenerate in BotFather, then `vpnctl config set ...`, `vpnctl push` |
| Backup identity (age secret key) | **offline only** | create a new identity, update `admin.age_recipient`, take a new backup |
