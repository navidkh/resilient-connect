#!/usr/bin/env bash
# resilient-connect server installer. Idempotent; safe to re-run.
#
# Usage (as root, from the deploy bundle directory /opt/vpn-deploy):
#   install.sh all        bootstrap + xray + awg + firewall + agent + apply
#   install.sh bootstrap  OS hardening (admin user, sshd, sysctl, updates, journald)
#   install.sh xray       install pinned Xray-core release
#   install.sh awg        install AmneziaWG (kernel module via DKMS, userspace fallback)
#   install.sh firewall   render + load nftables rules
#   install.sh agent      install health/diagnostic agent and timers
#   install.sh apply      install generated configs and reload services (no downtime for AWG peers)
#   install.sh snapshot   write an age-encrypted snapshot of server config + agent DB
#   install.sh selftest   run health checks once and print the result
#   install.sh hy2-renew  renew the Hysteria2 Let's Encrypt certificate if due (daily timer)
set -Eeuo pipefail
umask 077

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GEN="$HERE/generated"
# shellcheck source=/dev/null
[[ -f "$GEN/server.env" ]] && source "$GEN/server.env"
: "${XRAY_VERSION:=v26.11.9}" "${SSH_PORT:=22}" "${ADMIN_USER:=ops}" "${REBOOT_TIME_UTC:=03:10}"
: "${REPORT_HOUR_UTC:=06}"
export DEBIAN_FRONTEND=noninteractive

log()  { printf '\033[1;34m[%s]\033[0m %s\n' "$(date -u +%H:%M:%S)" "$*"; }
die()  { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }
trap 'die "failed at line $LINENO: $BASH_COMMAND"' ERR

require_root() { [[ $EUID -eq 0 ]] || die "run as root"; }

preflight() {
  require_root
  . /etc/os-release
  [[ "$ID" == "ubuntu" && "$VERSION_ID" == "24.04" ]] || die "Ubuntu 24.04 required (found $PRETTY_NAME)"
  [[ -f "$GEN/server.env" ]] || die "missing $GEN/server.env (deploy with vpnctl)"
}

wan_if() { ip -4 route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}'; }

# ------------------------------------------------------------------ bootstrap
do_bootstrap() {
  log "Updating packages"
  apt-get update -q
  apt-get -y -q -o Dpkg::Options::=--force-confold upgrade
  apt-get -y -q install nftables curl unzip jq python3 age ca-certificates bind9-dnsutils \
    unattended-upgrades chrony qrencode iproute2 software-properties-common sqlite3 git

  log "Admin user '$ADMIN_USER' (key-only, passwordless sudo)"
  if ! id "$ADMIN_USER" &>/dev/null; then
    useradd -m -s /bin/bash -G sudo "$ADMIN_USER"
    passwd -l "$ADMIN_USER" >/dev/null
  fi
  install -d -m 700 -o "$ADMIN_USER" -g "$ADMIN_USER" "/home/$ADMIN_USER/.ssh"
  [[ -s "$GEN/authorized_keys" ]] || die "generated/authorized_keys is empty - refusing to lock you out"
  install -m 600 -o "$ADMIN_USER" -g "$ADMIN_USER" "$GEN/authorized_keys" "/home/$ADMIN_USER/.ssh/authorized_keys"
  echo "$ADMIN_USER ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/90-vpn-admin
  chmod 440 /etc/sudoers.d/90-vpn-admin
  visudo -cq

  log "SSH hardening"
  cat > /etc/ssh/sshd_config.d/10-hardening.conf <<EOF
Port $SSH_PORT
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
MaxAuthTries 3
LoginGraceTime 20
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding local
AllowUsers $ADMIN_USER
ClientAliveInterval 300
EOF
  sshd -t
  systemctl reload ssh || systemctl reload sshd || true

  log "Kernel network tuning"
  cat > /etc/sysctl.d/90-vpn.conf <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.ip_forward = 1
net.ipv4.tcp_mtu_probing = 1
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.tcp_syncookies = 1
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
EOF
  sysctl --system >/dev/null

  log "Automatic security updates (reboot window ${REBOOT_TIME_UTC} UTC)"
  cat > /etc/apt/apt.conf.d/52vpn-unattended <<EOF
Unattended-Upgrade::Allowed-Origins { "\${distro_id}:\${distro_codename}-security"; "\${distro_id}ESMApps:\${distro_codename}-apps-security"; "LP-PPA-amnezia:\${distro_codename}"; };
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "${REBOOT_TIME_UTC}";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
EOF
  cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
  timedatectl set-timezone UTC

  log "Journald: short retention (privacy), bounded size"
  mkdir -p /etc/systemd/journald.conf.d
  cat > /etc/systemd/journald.conf.d/90-vpn.conf <<'EOF'
[Journal]
MaxRetentionSec=7day
SystemMaxUse=200M
EOF
  systemctl restart systemd-journald
  systemctl enable --now chrony >/dev/null 2>&1 || true
}

# ------------------------------------------------------------------ xray
do_xray() {
  log "Installing Xray-core $XRAY_VERSION"
  local arch zip url tmp
  case "$(uname -m)" in
    x86_64) arch=64 ;; aarch64) arch=arm64-v8a ;; *) die "unsupported arch $(uname -m)" ;;
  esac
  if [[ -x /usr/local/bin/xray ]] && /usr/local/bin/xray version | head -1 | grep -q "Xray ${XRAY_VERSION#v} "; then
    log "Xray $XRAY_VERSION already installed"
  else
    tmp="$(mktemp -d)"
    zip="Xray-linux-${arch}.zip"
    url="https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/${zip}"
    curl -fsSL --retry 3 -o "$tmp/$zip" "$url"
    curl -fsSL --retry 3 -o "$tmp/$zip.dgst" "$url.dgst"
    local want got
    want="$(awk -F'= ' '/SHA2-256/{print $2; exit}' "$tmp/$zip.dgst")"
    got="$(sha256sum "$tmp/$zip" | awk '{print $1}')"
    [[ -n "$want" && "$want" == "$got" ]] || die "Xray checksum mismatch (want=$want got=$got)"
    if [[ -n "${XRAY_SHA256:-}" ]]; then
      [[ "$XRAY_SHA256" == "$got" ]] || die "Xray checksum differs from pinned XRAY_SHA256"
    fi
    unzip -o -q "$tmp/$zip" xray -d "$tmp"
    install -m 755 "$tmp/xray" /usr/local/bin/xray
    rm -rf "$tmp"
  fi
  id xray &>/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin xray
  install -d -m 750 -o root -g xray /etc/xray
  install -m 644 "$HERE/systemd/xray.service" /etc/systemd/system/xray.service
  systemctl daemon-reload
}

# ------------------------------------------------------------------ amneziawg
awg_userspace_fallback() {
  log "Building amneziawg-go (userspace fallback)"
  local gov="1.24.11" tmp
  tmp="$(mktemp -d)"
  if ! command -v go >/dev/null || ! go version | grep -q "go1.2[4-9]"; then
    curl -fsSL -o "$tmp/go.tgz" "https://go.dev/dl/go${gov}.linux-amd64.tar.gz"
    local want
    want="$(curl -fsSL 'https://go.dev/dl/?mode=json&include=all' | jq -r --arg f "go${gov}.linux-amd64.tar.gz" '.[].files[] | select(.filename==$f) | .sha256' | head -1)"
    [[ "$(sha256sum "$tmp/go.tgz" | awk '{print $1}')" == "$want" ]] || die "Go checksum mismatch"
    rm -rf /usr/local/go && tar -C /usr/local -xzf "$tmp/go.tgz"
    export PATH="/usr/local/go/bin:$PATH"
  fi
  git clone -q --depth 1 -b v0.2.19 https://github.com/amnezia-vpn/amneziawg-go "$tmp/awg-go"
  (cd "$tmp/awg-go" && go build -o /usr/local/bin/amneziawg-go .)
  mkdir -p /etc/systemd/system/awg-quick@.service.d
  printf '[Service]\nEnvironment=WG_QUICK_USERSPACE_IMPLEMENTATION=amneziawg-go\n' \
    > /etc/systemd/system/awg-quick@.service.d/userspace.conf
  rm -rf "$tmp"
}

do_awg() {
  log "Installing AmneziaWG"
  if ! command -v awg >/dev/null; then
    add-apt-repository -y ppa:amnezia/ppa
    apt-get update -q
    apt-get -y -q install "linux-headers-$(uname -r)" || true
    apt-get -y -q install amneziawg-tools
    apt-get -y -q install amneziawg || log "amneziawg DKMS package failed to install"
  fi
  if ! modprobe amneziawg 2>/dev/null; then
    log "Kernel module unavailable - using userspace implementation"
    apt-get -y -q install git
    command -v amneziawg-go >/dev/null || awg_userspace_fallback
  fi
  install -d -m 700 /etc/amnezia/amneziawg
}

# ------------------------------------------------------------------ firewall
# Cloudflare IPv4 edge ranges (fallback if https://www.cloudflare.com/ips-v4 is unreachable)
CF_V4_FALLBACK="173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22"

cdn_sources() {
  # CDN_SOURCES env overrides (used by tests); otherwise fetch the official list
  if [[ -n "${CDN_SOURCES:-}" ]]; then echo "$CDN_SOURCES"; return; fi
  local live
  live="$(curl -fsS --max-time 10 https://www.cloudflare.com/ips-v4 2>/dev/null | grep -E '^[0-9.]+/[0-9]+$' | tr '\n' ' ')" || true
  echo "${live:-$CF_V4_FALLBACK}"
}

render_nft() {
  local wan; wan="$(wan_if)"; [[ -n "$wan" ]] || die "cannot detect WAN interface"
  local elements=""
  if [[ "${CDN_PORT:-0}" != "0" ]]; then
    elements="elements = { $(cdn_sources | xargs | sed 's/ /, /g') }"
  fi
  sed -e "s|@SSH_PORT@|${SSH_PORT}|g" -e "s|@XRAY_PORT@|${XRAY_PORT}|g" -e "s|@AWG_PORT@|${AWG_PORT}|g" \
      -e "s|@CDN_PORT@|${CDN_PORT:-0}|g" -e "s|@CDN_SET_ELEMENTS@|${elements}|g" \
      -e "s|@SUB_PORT@|${SUB_PORT:-0}|g" -e "s|@HY2_PORT@|${HY2_PORT:-443}|g" \
      -e "s|@AWG_SUBNET@|${AWG_SUBNET}|g" -e "s|@AWG_SERVER_IP@|${AWG_SERVER_IP}|g" \
      -e "s|@AWG_DIAG_PORT@|${AWG_DIAG_PORT}|g" -e "s|@DIAG_IP@|${DIAG_IP}|g" -e "s|@WAN_IF@|${wan}|g" \
      "$HERE/lib/nftables.conf.tmpl"
}

do_firewall() {
  log "Loading nftables firewall"
  command -v ufw >/dev/null && ufw disable >/dev/null 2>&1 || true
  render_nft > /etc/nftables.conf.new
  nft -c -f /etc/nftables.conf.new
  mv /etc/nftables.conf.new /etc/nftables.conf
  chmod 600 /etc/nftables.conf
  systemctl enable nftables >/dev/null 2>&1 || true
  nft -f /etc/nftables.conf
}

# ------------------------------------------------------------------ agent
do_agent() {
  log "Installing vpn-agent"
  install -d -m 755 /opt/vpn-agent
  install -m 755 "$HERE/agent/vpn_agent.py" /opt/vpn-agent/vpn_agent.py
  install -m 644 "$HERE/agent/diag_page.html" /opt/vpn-agent/diag_page.html
  install -d -m 700 /etc/vpn-agent /var/lib/vpn-agent
  local u
  for u in vpn-agent-diag.service vpn-agent-check.service vpn-agent-check.timer \
           vpn-agent-report.service vpn-backup.service vpn-backup.timer vpn-hy2-renew.service vpn-hy2-renew.timer; do
    install -m 644 "$HERE/systemd/$u" "/etc/systemd/system/$u"
  done
  sed "s/@REPORT_HOUR@/${REPORT_HOUR_UTC}/" "$HERE/systemd/vpn-agent-report.timer" \
    > /etc/systemd/system/vpn-agent-report.timer
  systemctl daemon-reload
}

# ------------------------------------------------------------------ apply configs
do_cdn_cert() {
  [[ "${CDN_PORT:-0}" != "0" ]] || return 0
  if [[ ! -s /etc/xray/cdn.crt || ! -s /etc/xray/cdn.key ]]; then
    log "Creating origin certificate for the CDN route (Cloudflare SSL mode: Full)"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
      -subj "/CN=${CDN_HOST}" -addext "subjectAltName=DNS:${CDN_HOST}" \
      -keyout /etc/xray/cdn.key -out /etc/xray/cdn.crt 2>/dev/null
  fi
  chown root:xray /etc/xray/cdn.key /etc/xray/cdn.crt
  chmod 640 /etc/xray/cdn.key /etc/xray/cdn.crt
}

ACME_DIR=/etc/vpn-acme
CF_TOKEN_FILE="$ACME_DIR/cloudflare.token"

# Official lego build (Ubuntu's package is built without the Cloudflare provider), pinned + checksum-verified.
LEGO_VERSION="${LEGO_VERSION:-4.33.0}"
LEGO_BIN=/usr/local/bin/lego-vpn
install_lego() {
  if [[ -x "$LEGO_BIN" ]] && "$LEGO_BIN" --version 2>/dev/null | grep -q "$LEGO_VERSION"; then return 0; fi
  log "Installing lego v${LEGO_VERSION} (official release, checksum-verified)"
  local tmp tgz sums want got base="https://github.com/go-acme/lego/releases/download/v${LEGO_VERSION}"
  tmp="$(mktemp -d)"
  tgz="lego_v${LEGO_VERSION}_linux_amd64.tar.gz"; sums="lego_${LEGO_VERSION}_checksums.txt"
  curl -fsSL --retry 3 -o "$tmp/$tgz" "$base/$tgz" || die "cannot download $base/$tgz"
  curl -fsSL --retry 3 -o "$tmp/$sums" "$base/$sums" || die "cannot download $base/$sums"
  want="$(awk -v f="$tgz" '$2==f{print $1}' "$tmp/$sums")"
  got="$(sha256sum "$tmp/$tgz" | cut -d' ' -f1)"
  [[ -n "$want" && "$want" == "$got" ]] || die "lego checksum mismatch"
  tar -xzf "$tmp/$tgz" -C "$tmp" lego
  install -m 755 "$tmp/lego" "$LEGO_BIN"
  rm -rf "$tmp"
}

# Real certificate for Hysteria2 via Let's Encrypt DNS-01 through Cloudflare. The name never needs
# an A record, so the CDN domain is not linked to this server's IP. Returns 0 if the cert changed.
hy2_acme() {
  local mode="$1"   # run | renew
  [[ -s "$CF_TOKEN_FILE" ]] || die "HY2_DOMAIN=${HY2_DOMAIN} needs a Cloudflare token in $CF_TOKEN_FILE (see docs/CDN.md)"
  install_lego
  local before after crt="$ACME_DIR/lego/certificates/${HY2_DOMAIN}.crt"
  before="$(sha256sum "$crt" 2>/dev/null | cut -d' ' -f1 || true)"
  local args=(--accept-tos --email "acme@${HY2_DOMAIN#*.}" --dns cloudflare --dns.resolvers 1.1.1.1:53
              --domains "$HY2_DOMAIN" --key-type ec256 --path "$ACME_DIR/lego")
  if [[ "$mode" == renew && -s "$crt" ]]; then
    CF_DNS_API_TOKEN="$(cat "$CF_TOKEN_FILE")" "$LEGO_BIN" "${args[@]}" renew --days 30 >/dev/null 2>"$ACME_DIR/last.log" \
      || die "certificate renewal failed: $(tail -n 3 "$ACME_DIR/last.log")"
  elif [[ ! -s "$crt" ]]; then
    log "Requesting Let's Encrypt certificate for $HY2_DOMAIN (DNS check via Cloudflare, ~1 min)"
    CF_DNS_API_TOKEN="$(cat "$CF_TOKEN_FILE")" "$LEGO_BIN" "${args[@]}" run >/dev/null 2>"$ACME_DIR/last.log" \
      || die "certificate request failed (check the Cloudflare token): $(tail -n 3 "$ACME_DIR/last.log")"
  fi
  [[ -s "$crt" ]] || die "no certificate for $HY2_DOMAIN"
  after="$(sha256sum "$crt" | cut -d' ' -f1)"
  if [[ "$before" != "$after" ]] || ! cmp -s "$crt" /etc/xray/hy2.crt; then
    install -m 640 -o root -g xray "$crt" /etc/xray/hy2.crt
    install -m 640 -o root -g xray "$ACME_DIR/lego/certificates/${HY2_DOMAIN}.key" /etc/xray/hy2.key
    return 0
  fi
  return 1
}

do_hy2_renew() {
  [[ -n "${HY2_DOMAIN:-}" ]] || return 0
  if hy2_acme renew; then
    log "Hysteria2 certificate renewed - restarting xray"
    systemctl restart xray
  fi
}

do_hy2_cert() {
  if [[ -n "${HY2_DOMAIN:-}" ]]; then
    install -d -m 700 "$ACME_DIR"
    hy2_acme run || true
    systemctl enable --now vpn-hy2-renew.timer >/dev/null 2>&1 || true
    return 0
  fi
  # no domain: self-signed cert; clients skip verification but the traffic is Salamander-obfuscated
  if [[ -s /etc/xray/hy2.crt ]] && ! openssl x509 -in /etc/xray/hy2.crt -noout -issuer | grep -q "CN *= *${HY2_SNI:-www.samsung.com}"; then
    rm -f /etc/xray/hy2.crt /etc/xray/hy2.key   # switching back from a real certificate
  fi
  if [[ ! -s /etc/xray/hy2.crt || ! -s /etc/xray/hy2.key ]]; then
    log "Creating Hysteria2 certificate"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
      -subj "/CN=${HY2_SNI:-www.samsung.com}" -keyout /etc/xray/hy2.key -out /etc/xray/hy2.crt 2>/dev/null
  fi
  chown root:xray /etc/xray/hy2.key /etc/xray/hy2.crt
  chmod 640 /etc/xray/hy2.key /etc/xray/hy2.crt
}

do_apply() {
  log "Applying generated configuration"
  do_cdn_cert
  do_hy2_cert
  install -m 640 -o root -g xray "$GEN/xray.json" /etc/xray/config.next.json
  local xout
  if ! xout="$(/usr/local/bin/xray run -test -c /etc/xray/config.next.json 2>&1)"; then
    printf '%s\n' "$xout" | tail -20 >&2
    die "xray config test failed (output above)"
  fi
  mv /etc/xray/config.next.json /etc/xray/config.json
  install -m 600 "$GEN/awg0.conf" /etc/amnezia/amneziawg/awg0.conf
  install -m 600 "$GEN/agent.json" /etc/vpn-agent/agent.json
  [[ -f "$GEN/backup_recipient" ]] && install -m 600 "$GEN/backup_recipient" /etc/vpn-agent/backup_recipient

  systemctl enable xray >/dev/null 2>&1
  systemctl restart xray
  systemctl enable awg-quick@awg0 >/dev/null 2>&1
  if ip link show awg0 &>/dev/null; then
    # hot-reload peers without dropping existing sessions
    awg syncconf awg0 <(awg-quick strip awg0)
  else
    systemctl start awg-quick@awg0
  fi
  systemctl enable --now vpn-agent-check.timer vpn-agent-report.timer vpn-backup.timer >/dev/null 2>&1
  systemctl enable vpn-agent-diag >/dev/null 2>&1
  systemctl restart vpn-agent-diag
  sleep 2
  systemctl is-active --quiet xray || die "xray is not running"
  systemctl is-active --quiet awg-quick@awg0 || die "awg-quick@awg0 is not running"
  log "Apply complete"
}

do_snapshot() {
  local rcpt=/etc/vpn-agent/backup_recipient out=/var/backups/vpn
  [[ -s "$rcpt" ]] || { log "no backup recipient configured; skipping"; return 0; }
  install -d -m 700 "$out"
  local f; f="$out/snapshot-$(date -u +%Y%m%dT%H%M%SZ).tar.gz.age"
  sqlite3 /var/lib/vpn-agent/agent.db ".backup /var/lib/vpn-agent/agent.db.bak" 2>/dev/null || \
    cp /var/lib/vpn-agent/agent.db /var/lib/vpn-agent/agent.db.bak 2>/dev/null || true
  local items=(etc/xray etc/amnezia/amneziawg etc/vpn-agent etc/nftables.conf)
  [[ -f /var/lib/vpn-agent/agent.db.bak ]] && items+=(var/lib/vpn-agent/agent.db.bak)
  tar -C / -czf - "${items[@]}" | age -R "$rcpt" -o "$f"
  rm -f /var/lib/vpn-agent/agent.db.bak
  ls -1t "$out"/snapshot-*.age | tail -n +15 | xargs -r rm -f   # keep 14
  log "snapshot written: $f"
}

do_selftest() { /usr/bin/python3 /opt/vpn-agent/vpn_agent.py check --no-alerts; }

main() {
  local cmd="${1:-}"
  case "$cmd" in
    all)       preflight; do_bootstrap; do_xray; do_awg; do_firewall; do_agent; do_apply; do_selftest || true ;;
    bootstrap) preflight; do_bootstrap ;;
    xray)      preflight; do_xray ;;
    awg)       preflight; do_awg ;;
    firewall)  preflight; do_firewall ;;
    agent)     preflight; do_agent ;;
    apply)     preflight; do_firewall; do_agent; do_apply ;;
    snapshot)  require_root; do_snapshot ;;
    selftest)  require_root; do_selftest ;;
    hy2-renew) require_root; do_hy2_renew ;;
    render-nft) render_nft ;;
    *) sed -n '2,16p' "$0"; exit 1 ;;
  esac
}
main "$@"
