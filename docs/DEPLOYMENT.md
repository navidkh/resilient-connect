# Deployment (from zero)

Time needed: about 45 minutes in total, about 5 minutes of which is unattended installation per server.

## 0. Admin workstation (once)

Requirements: Python ≥ 3.10, OpenSSH client, `age`, git. These work on macOS, Linux, or Windows with WSL.

```bash
git clone git@github.com:<you>/resilient-connect.git && cd resilient-connect
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[qr]"
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519        # skip if you already have a key
age-keygen -o ~/vpn-backup-identity.txt           # PRINT/STORE OFFLINE, then delete from disk (see BACKUP-RECOVERY.md)
vpnctl init
vpnctl config set admin.age_recipient "$(grep -o 'age1[0-9a-z]*' ~/vpn-backup-identity.txt)"
```

Optional alerts (recommended):

```bash
# Telegram: create a bot with @BotFather, send it one message, then read the chat id from
# https://api.telegram.org/bot<TOKEN>/getUpdates
vpnctl config set alerts.backend telegram
vpnctl config set alerts.telegram_bot_token 123456:ABC...
vpnctl config set alerts.telegram_chat_id 123456789
# or ntfy: vpnctl config set alerts.backend ntfy; vpnctl config set alerts.ntfy_url https://ntfy.sh/<long-random-topic>
```

## 1. Order the two VPS (needs approval; see PROVIDERS.md)

Choose Ubuntu 24.04 and add your SSH public key at creation. Note each IPv4 address.

## 2. Register servers

```bash
vpnctl server add s1 --host 203.0.113.11 --provider netcup --location Nuremberg --cost 3.88
vpnctl server add s2 --host 198.51.100.22 --provider ovh --location Warsaw --cost 4.76
vpnctl cost
```

`server add` generates per-server REALITY keys, short IDs, an XHTTP path, AWG keys, a random UDP port, AWG 2.0 obfuscation parameters, and staggered automatic-reboot windows.

## 3. Deploy

```bash
vpnctl deploy s1
vpnctl deploy s2
```

The first deploy connects as `root` and runs `install.sh all`:

1. Updates packages and installs nftables, chrony, unattended-upgrades and other tools.
2. Creates the admin user `ops` (key-only, passwordless sudo). **Root login and password authentication are disabled.**
3. Applies sysctl settings: BBR, forwarding, redirect protection.
4. Sets journald to 7-day retention.
5. Installs Xray v26.11.9 from GitHub and verifies the release's SHA-256 digest. It runs as the `xray` user under a hardened systemd unit.
6. Installs AmneziaWG from the Amnezia PPA as a DKMS kernel module. If the module can't load, it automatically falls back to `amneziawg-go`.
7. Loads the nftables default-deny firewall: only SSH, 443/tcp and the AWG UDP port are open.
8. Installs vpn-agent: diagnostics endpoint, 5-minute checks, daily report, nightly encrypted snapshot.
9. Applies the configuration and runs a self-test.

From then on, vpnctl connects as `ops`. If the host key changes unexpectedly, SSH refuses to connect. Host keys are pinned in `~/.vpnctl/known_hosts`.

## 4. Pick the REALITY camouflage domain (recommended)

```bash
vpnctl reality-scan s1
vpnctl server set-sni s1 <fast OK domain>     # only if better than the default
vpnctl push
```

A good target supports TLS 1.3 and X25519, answers fast from the server, is not blocked in the target country, and doesn't redirect. The default is `www.microsoft.com`. Field reports show whether a different SNI performs better.

## 5. Verify

```bash
vpnctl status --refresh     # all checks OK; peer probes S1→S2 and S2→S1 OK
vpnctl dashboard            # open the printed index.html
```

## 6. Add users and onboard

```bash
vpnctl user add mom          # pushes to both servers, writes ~/.vpnctl/out/users/mom/
open ~/.vpnctl/out/users/mom/onboarding.html
```

Send the three prepared messages, in order, over a private chat. Then follow the field-validation protocol in [TESTING.md](TESTING.md).

## Re-running

`install.sh` is idempotent. `vpnctl deploy <s> --step <step>` re-runs a single stage: `xray`, `awg`, `firewall`, `agent`, `apply` or `selftest`.
