# resilient-connect

A private connectivity system for 10 to 15 known people. It is built to stay usable on restrictive, unreliable networks, and the first target is iPhone users on the MCI mobile network.

| | |
|---|---|
| Primary method | **VLESS + REALITY** on TCP/443. There are two transports: *Vision* (main) and *XHTTP* (backup), on the same port. |
| Secondary method | **AmneziaWG 2.0** (obfuscated WireGuard) on a random high UDP port |
| Servers | 2 Ubuntu 24.04 VPS at two independent providers in two European countries |
| Client | **Hiddify** (iOS and Android). One paste imports 4 configs, and Hiddify picks the one that works. |
| Admin tool | `vpnctl`, which runs on the admin's computer. All secrets stay in `~/.vpnctl` and never go to git. |
| Monitoring | Health checks every 5 min, REALITY self-probes and cross-probes, alerts (Telegram/ntfy/webhook) and a daily report |
| Field diagnostics | A personal test link that works **only inside the tunnel**. It measures latency, download/upload, stability and device OS, and records the network operator (ASN). |
| Budget | About EUR 9 per month estimated for both servers. Nothing is bought without approval. |

```
 iPhone (Hiddify) ──REALITY/443──▶ S1 (provider A, country X) ──▶ internet
        │        ──REALITY/443──▶ S2 (provider B, country Y) ──▶ internet
        └────────AmneziaWG/UDP──▶ S1 / S2 (fallback)
 admin laptop ──SSH (keys only)──▶ S1, S2   (deploy, status, dashboard; no web admin exposed)
```

## Quick start (admin)

```bash
pip install -e ".[qr]"            # Python ≥ 3.10; also needs: ssh, age
vpnctl init
vpnctl config set admin.age_recipient age1...      # backup public key (see docs/BACKUP-RECOVERY.md)
vpnctl config set alerts.backend telegram           # optional, see docs/OPERATIONS.md
vpnctl server add s1 --host <IP1> --provider netcup --location Nuremberg --cost 3.88
vpnctl server add s2 --host <IP2> --provider ovh    --location Warsaw    --cost 4.76
vpnctl deploy all                                    # hardens + installs everything (≈5 min/server)
vpnctl user add mom                                  # creates credentials + onboarding package
vpnctl status --refresh && vpnctl dashboard
```

## Documentation

| Doc | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Design, protocols, data flows, design decisions |
| [docs/PROVIDERS.md](docs/PROVIDERS.md) | Provider choice, verified prices, budget |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Step-by-step deployment from zero |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | Runbooks: users, alerts, blocking response, upgrades |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model, hardening, privacy, what is and isn't logged |
| [docs/BACKUP-RECOVERY.md](docs/BACKUP-RECOVERY.md) | Encrypted backups, restore, disaster recovery |
| [docs/TESTING.md](docs/TESTING.md) | Automated tests, and the **field-validation protocol for the target network** |
| [docs/guides/iphone-fa.md](docs/guides/iphone-fa.md) | Persian iPhone guide (for the end user) |
| [docs/guides/android-fa.md](docs/guides/android-fa.md) / [android-en.md](docs/guides/android-en.md) | Android onboarding |

## Test status

- `pytest`: 225 unit tests (keys, provisioning, revocation, rendering, backups, privacy filters, secret scanning)
- `tests/e2e/run_e2e.sh`: an end-to-end test in network namespaces with real Xray, sing-box (Hiddify's core), amneziawg-go and nftables. It covers 58 checks: 51 on the system and 7 on the diagnostic page's browser logic.
- **The target network has not been validated yet.** None of the above runs from MCI. Real-world validation follows [docs/TESTING.md](docs/TESTING.md#field-validation-protocol), and it is only complete when field reports from the target network appear in the dashboard.
