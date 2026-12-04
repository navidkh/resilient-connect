#!/usr/bin/env bash
# Install the vpnctl admin web UI on the machine that holds the vpnctl state, reachable ONLY
# through your Tailscale network at https://<this-machine>.<tailnet>.ts.net:8443
# Run as root from the repository directory (with the venv created).
set -Eeuo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VPNCTL="$REPO/.venv/bin/vpnctl"
[[ $EUID -eq 0 ]] || { echo "run as root"; exit 1; }
[[ -x "$VPNCTL" ]] || { echo "missing $VPNCTL (create the venv first)"; exit 1; }

if ! command -v tailscale >/dev/null; then
  curl -fsSL https://tailscale.com/install.sh | sh
fi
systemctl enable --now tailscaled
if ! tailscale status >/dev/null 2>&1; then
  echo ">>> Open the login URL below on your phone/laptop and approve this server in your Tailscale account."
  # netfilter off: our nftables ruleset stays authoritative; no exit node / subnet routes needed
  tailscale up --netfilter-mode=off --ssh=false --hostname=vpn-admin --accept-dns=false
fi
# The VPN server must keep its normal resolver: MagicDNS (100.100.100.100) would route every DNS
# query over tailscale0, which this server is not allowed to open connections into.
tailscale set --accept-dns=false

LOGIN="$(tailscale status --json | python3 -c 'import json,sys;d=json.load(sys.stdin);print(d["User"][str(d["Self"]["UserID"])]["LoginName"])')"
echo "Tailscale login of this node's owner: $LOGIN"
"$VPNCTL" config set ui.allowed_logins "$LOGIN"

cat > /etc/systemd/system/vpnctl-ui.service <<UNIT
[Unit]
Description=vpnctl admin web UI (localhost only, published via tailscale serve)
After=network-online.target tailscaled.service

[Service]
Environment=VPNCTL_HOME=/root/.vpnctl
WorkingDirectory=$REPO
ExecStart=$VPNCTL ui --port 8787
Restart=always
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now vpnctl-ui
sleep 1
systemctl is-active --quiet vpnctl-ui || { journalctl -u vpnctl-ui -n 20 --no-pager; exit 1; }

# HTTPS with a valid certificate, tailnet-only (not Funnel)
tailscale serve --bg --https=8443 http://127.0.0.1:8787
DNS="$(tailscale status --json | python3 -c 'import json,sys;print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))')"
echo
echo "Admin UI: https://$DNS:8443   (only from devices logged into your Tailscale as $LOGIN)"
