# Project status — 2026-12-02

## DONE
- Admin CLI `vpnctl`: per-user credentials, provisioning, revocation, rotation, server add/replace/key rotation, cost tracking, encrypted backup/restore, HTML dashboard, REALITY camouflage scanner.
- Server installer (Ubuntu 24.04, idempotent): hardening, pinned Xray v26.11.9 with checksum check, AmneziaWG 2.0 (DKMS with userspace fallback), nftables default-deny, journald retention, unattended upgrades, systemd sandboxing.
- vpn-agent: diagnostics page that only works inside the tunnel, 5-minute health checks with REALITY self- and peer-probes, alerts, daily report, nightly encrypted snapshot.
- Onboarding: Persian iPhone and Android messages and guides, single-paste import of 4 configs, AWG fallback files, QR codes.
- Tests: 225 unit tests, plus an e2e test with 58 checks (51 system, 7 page logic) using real Xray, sing-box, amneziawg-go and nftables. The `install.sh` xray and agent stages were exercised on Ubuntu 24.04, and the systemd units pass `systemd-analyze verify`.

## BLOCKED (needs the administrator)
- **VPS purchase:** approval is needed for netcup VPS nano (6-month term, ≈ €23 committed) and OVHcloud VPS-1 (monthly, ≈ €4.8/mo).
- **GitHub:** create an empty private repository so the code can be pushed. Secrets are excluded by design.

## NOT YET VALIDATED
- Real VPS install end to end: the AmneziaWG PPA/DKMS path and the full `bootstrap` stage with real systemd and sshd.
- Real Hiddify iOS app import and the VPN permission flow.
- **Target network (MCI):** no evidence exists yet. Follow TESTING.md → field-validation protocol.
