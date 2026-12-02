# Backup and recovery

## What needs backing up

The **only irreplaceable data is the admin state** (`~/.vpnctl`), which holds every key and every user. Servers are disposable: they are rebuilt entirely from the state with `vpnctl deploy`.

| Item | Backup | Notes |
|---|---|---|
| Admin state | `vpnctl backup create`, encrypted with age to the offline recipient | Do this after every user or server change, and weekly |
| Server config + agent DB | `vpn-backup.timer` nightly; age-encrypted snapshot in `/var/backups/vpn` (keeps 14) | The server holds only the *public* recipient and can't decrypt its own backups |
| Backup identity (age secret key) | On paper or in a password manager, plus a USB stick | **Without it, backups can't be restored.** Never store it on a server or in git. |

## Set up (once)

```bash
age-keygen -o vpn-backup-identity.txt
grep 'public key' vpn-backup-identity.txt        # age1... -> this is the recipient
vpnctl config set admin.age_recipient age1...
# store vpn-backup-identity.txt in your password manager (secure note) AND on a USB stick, then:
shred -u vpn-backup-identity.txt
vpnctl push        # gives servers the recipient for their nightly snapshots
```

## Routine

```bash
vpnctl backup create --dest ~/vpn-backups         # keeps the newest 30
# copy the newest .age file to a second place (cloud drive / USB). It is safe to store anywhere: it is encrypted.
```

Check periodically (monthly) that backups really restore. Do it on a machine where the identity is available:

```bash
vpnctl backup verify ~/vpn-backups/vpnctl-state-<ts>.tar.gz.age --identity /path/to/identity.txt
```

## Recovery scenarios

### A. Admin laptop lost or broken

```bash
pip install -e ".[qr]"            # on the new machine, from the GitHub repo
vpnctl restore ~/vpn-backups/vpnctl-state-<ts>.tar.gz.age --identity /media/usb/vpn-backup-identity.txt
# new SSH key? add it to the servers' ops authorized_keys first (provider console), or:
vpnctl status --refresh
```

If the laptop may have been stolen, **rotate everything**: `vpnctl server rotate-keys s1`, `vpnctl server rotate-keys s2`, `vpnctl user rotate <each>`, `vpnctl push`, then re-send the profiles.

### B. A server is dead or its IP is blocked (users keep working on the other server)

```bash
# 1. order replacement VPS (approval), Ubuntu 24.04, with your SSH key
vpnctl server replace s1 --host <new-ip>
vpnctl deploy s1
vpnctl status --refresh
# 2. IP changed -> re-send message 2 (config) to each user
for u in $(vpnctl user list | awk '$2=="active"{print $1}'); do vpnctl user profile $u; done
# 3. cancel the old VPS at the provider
```

The REALITY and AWG keys are reused, so only the IP in the client configs changes.

### C. A server's configuration is corrupted

`vpnctl deploy s1 --step apply` re-renders everything from the state. A nightly snapshot of what the server last had is in `/var/backups/vpn/`. Decrypt it locally with the identity if you need to compare.

### D. Both servers down (e.g. provider-wide incident)

Users fall back to nothing. Order a server at a third provider (IONOS is pre-checked in PROVIDERS.md), run `vpnctl server add s3 ...` and `vpnctl deploy s3`, then re-send profiles (they now include S3).

## Recovery time objectives

| Scenario | Users affected | Admin time to restore |
|---|---|---|
| One server down | None (automatic fallback) | ≈ 20 min plus provider provisioning |
| Admin laptop lost | None (servers keep running) | ≈ 15 min |
| IP blocked on the target network | Users on that server, until Hiddify switches | ≈ 30 min, plus re-sending one message per user |
