#!/usr/bin/env bash
# End-to-end test in Linux network namespaces (needs root, no VPS, no internet for the data path).
#
#   rc-cli (phone)  45.90.0.2 ----- 45.90.0.1  rc-srv (VPS)  45.91.0.1 ----- 45.91.0.2  rc-net ("internet")
#
# Real binaries: Xray-core (server), sing-box (= Hiddify's core, REALITY/Vision client),
# Xray (XHTTP client), amneziawg-go + awg (AmneziaWG server and client), nftables rules
# rendered by server/install.sh, vpn-agent, configs rendered by vpnctl.
#
# Required env (defaults match the dev sandbox):
#   XRAY_BIN SINGBOX_BIN AWG_GO_BIN AWG_BIN
set -Eeuo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
WORK="$HERE/.work"
: "${XRAY_BIN:=/opt/testbin/xray-26.11.9}" "${SINGBOX_BIN:=/opt/testbin/sing-box}"
: "${AWG_GO_BIN:=/opt/testbin/amneziawg-go}" "${AWG_BIN:=/opt/testbin/awg}"
export XRAY_BIN AWG_BIN
PIDS=()

cleanup() {
  for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
  for ns in rc-cli rc-cli2 rc-srv rc-net; do ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null || true; done
  sleep 0.5
  for ns in rc-cli rc-cli2 rc-srv rc-net; do ip netns del "$ns" 2>/dev/null || true; done
}
trap cleanup EXIT
log() { printf '\033[1;34m[e2e]\033[0m %s\n' "$*"; }

cleanup; rm -rf "$WORK"; mkdir -p "$WORK"; chmod 700 "$WORK"
for b in "$XRAY_BIN" "$SINGBOX_BIN" "$AWG_GO_BIN" "$AWG_BIN"; do [[ -x "$b" ]] || { echo "missing $b"; exit 1; }; done

# ------------------------------------------------------------------ topology
log "creating namespaces"
for ns in rc-cli rc-srv rc-net; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
ip link add v-cli type veth peer name v-srv-c
ip link set v-cli netns rc-cli; ip link set v-srv-c netns rc-srv
ip link add v-net type veth peer name v-srv-n
ip link set v-net netns rc-net; ip link set v-srv-n netns rc-srv
ip -n rc-cli addr add 45.90.0.2/24 dev v-cli; ip -n rc-cli link set v-cli up
# a second phone on another network, for the device-limit test
ip netns add rc-cli2; ip -n rc-cli2 link set lo up
ip link add v-cli2 type veth peer name v-srv-c2
ip link set v-cli2 netns rc-cli2; ip link set v-srv-c2 netns rc-srv
ip -n rc-cli2 addr add 45.92.0.2/24 dev v-cli2; ip -n rc-cli2 link set v-cli2 up
ip -n rc-srv addr add 45.92.0.1/24 dev v-srv-c2; ip -n rc-srv link set v-srv-c2 up
ip -n rc-srv addr add 45.90.0.1/24 dev v-srv-c; ip -n rc-srv link set v-srv-c up
ip -n rc-srv addr add 45.91.0.1/24 dev v-srv-n; ip -n rc-srv link set v-srv-n up
ip -n rc-net addr add 45.91.0.2/24 dev v-net; ip -n rc-net link set v-net up
ip -n rc-srv route add default via 45.91.0.2 dev v-srv-n
ip -n rc-net route add 45.90.0.0/24 via 45.91.0.1
ip netns exec rc-srv sysctl -qw net.ipv4.ip_forward=1

# ------------------------------------------------------------------ "internet": website + REALITY camouflage target
log "starting internet services"
mkdir -p "$WORK/www"; echo "internet-ok" > "$WORK/www/index.html"
ip netns exec rc-net python3 -m http.server 80 --bind 45.91.0.2 --directory "$WORK/www" >/dev/null 2>&1 & PIDS+=($!)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$WORK/t.key" -out "$WORK/t.crt" \
  -days 2 -subj "/CN=www.e2e-target.test" -addext "subjectAltName=DNS:www.e2e-target.test" 2>/dev/null
ip netns exec rc-net openssl s_server -accept 443 -cert "$WORK/t.crt" -key "$WORK/t.key" -tls1_3 -alpn h2,http/1.1 \
  -www -quiet >/dev/null 2>&1 & PIDS+=($!)

# ------------------------------------------------------------------ admin side: vpnctl state
log "vpnctl: init, server, users, profiles"
export VPNCTL_HOME="$WORK/state"
VPNCTL=(python3 -m vpnctl)
cd "$REPO"
ssh-keygen -q -t ed25519 -N '' -f "$WORK/admin_key"
"${VPNCTL[@]}" init >/dev/null
"${VPNCTL[@]}" config set admin.ssh_public_key_file "$WORK/admin_key.pub" >/dev/null
"${VPNCTL[@]}" server add s1 --host 45.90.0.1 --provider lab --location netns --cost 0 --sni www.e2e-target.test >/dev/null
python3 - <<'EOF'
from vpnctl.state import State
st = State.load(); st.servers["s1"]["xray"]["reality"]["target"] = "45.91.0.2:443"; st.save()
EOF
"${VPNCTL[@]}" server set-cdn s1 cdn.e2e.test >/dev/null
# origin certificate for the CDN route (install.sh creates it on real servers)
mkdir -p /etc/xray
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=cdn.e2e.test" \
  -addext "subjectAltName=DNS:cdn.e2e.test" -keyout /etc/xray/cdn.key -out /etc/xray/cdn.crt 2>/dev/null
CDN_PIN="$(openssl x509 -in /etc/xray/cdn.crt -outform DER | sha256sum | awk '{print $1}')"
export CDN_PIN
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=www.e2e-target.test" \
  -keyout /etc/xray/hy2.key -out /etc/xray/hy2.crt 2>/dev/null
"${VPNCTL[@]}" user add mom --no-push >/dev/null
"${VPNCTL[@]}" user add dad --no-push >/dev/null
"${VPNCTL[@]}" user limit mom 1 --no-push >/dev/null
"${VPNCTL[@]}" server render s1 >/dev/null
GEN="$VPNCTL_HOME/out/servers/s1"

# ------------------------------------------------------------------ server side
start_server() {
  log "server: firewall, AmneziaWG, Xray, agent"
  mkdir -p "$WORK/srvbundle/generated" /run/xray
  cp -r "$REPO/server/." "$WORK/srvbundle/"; cp "$GEN"/* "$WORK/srvbundle/generated/"
  # in the lab the "phone" stands in for Cloudflare's edge, so it is the allowed CDN source
  CDN_SOURCES="45.90.0.0/24" ip netns exec rc-srv bash "$WORK/srvbundle/install.sh" render-nft > "$WORK/nft.conf"
  ip netns exec rc-srv nft -f "$WORK/nft.conf"
  if ! ip -n rc-srv link show awg0 &>/dev/null; then
    ip netns exec rc-srv "$AWG_GO_BIN" awg0
    for _ in $(seq 20); do ip -n rc-srv link show awg0 &>/dev/null && break; sleep 0.2; done
    ip -n rc-srv addr add 10.66.1.1/24 dev awg0
    ip -n rc-srv link set awg0 mtu 1280 up
  fi
  python3 "$HERE/awg_strip.py" "$GEN/awg0.conf" > "$WORK/awg0.stripped"
  ip netns exec rc-srv "$AWG_BIN" syncconf awg0 "$WORK/awg0.stripped"
  ip netns exec rc-srv "$XRAY_BIN" run -test -c "$GEN/xray.json" >/dev/null
  ip netns exec rc-srv "$XRAY_BIN" run -c "$GEN/xray.json" >"$WORK/xray.log" 2>&1 & XRAY_PID=$!; PIDS+=("$XRAY_PID")
  if [[ -z "${AGENT_PID:-}" ]]; then
    mkdir -p "$WORK/agentstate"
    VPN_AGENT_CONFIG="$GEN/agent.json" VPN_AGENT_STATE="$WORK/agentstate" VPN_AGENT_LIMIT_INTERVAL=2 VPN_AGENT_METER_INTERVAL=2 \
      ip netns exec rc-srv python3 "$REPO/server/agent/vpn_agent.py" serve >"$WORK/agent.log" 2>&1 & AGENT_PID=$!; PIDS+=("$AGENT_PID")
  fi
  sleep 2
}
start_server
# a "secret" local service on the server that tunnel users must never reach
ip netns exec rc-srv python3 -m http.server 7777 --bind 0.0.0.0 --directory "$WORK" >/dev/null 2>&1 & PIDS+=($!)

# ------------------------------------------------------------------ clients (in the phone namespace)
start_clients() {
  log "clients: sing-box (Vision) and xray (XHTTP) for mom and dad"
  python3 "$HERE/make_clients.py" "$WORK" "$VPNCTL_HOME"
  for u in mom dad; do
    ip netns exec rc-cli "$SINGBOX_BIN" run -c "$WORK/sb-$u.json" >"$WORK/sb-$u.log" 2>&1 & PIDS+=($!)
    ip netns exec rc-cli "$XRAY_BIN" run -c "$WORK/xh-$u.json" >"$WORK/xh-$u.log" 2>&1 & PIDS+=($!)
    ip netns exec rc-cli "$XRAY_BIN" run -c "$WORK/cdn-$u.json" >"$WORK/cdn-$u.log" 2>&1 & PIDS+=($!)
    ip netns exec rc-cli "$SINGBOX_BIN" run -c "$WORK/hy-$u.json" >"$WORK/hy-$u.log" 2>&1 & PIDS+=($!)
  done
  ip netns exec rc-cli2 "$SINGBOX_BIN" run -c "$WORK/sb-mom2.json" >"$WORK/sb-mom2.log" 2>&1 & PIDS+=($!)
  log "client: AmneziaWG (mom)"
  ip netns exec rc-cli "$AWG_GO_BIN" awgc0
  for _ in $(seq 20); do ip -n rc-cli link show awgc0 &>/dev/null && break; sleep 0.2; done
  python3 "$HERE/awg_strip.py" "$VPNCTL_HOME/out/users/mom/awg-S1.conf" > "$WORK/awgc.stripped"
  ip netns exec rc-cli "$AWG_BIN" setconf awgc0 "$WORK/awgc.stripped"
  ip -n rc-cli addr add "$(awk -F' = ' '/^Address/{print $2}' "$VPNCTL_HOME/out/users/mom/awg-S1.conf")" dev awgc0
  ip -n rc-cli link set awgc0 mtu 1280 up
  # route "internet" + diag IP through the tunnel; the server endpoint stays on the direct link
  ip -n rc-cli route add 45.91.0.0/24 dev awgc0
  ip -n rc-cli route add 203.0.113.10/32 dev awgc0
  ip -n rc-cli route add 10.66.1.0/24 dev awgc0
  sleep 2
}
start_clients

# ------------------------------------------------------------------ assertions
log "running assertions"
export WORK REPO
ip netns exec rc-cli python3 "$HERE/assertions.py" phase1
log "subscription link (auto-updating profile)"
ip netns exec rc-cli python3 "$HERE/assertions.py" subscription
log "device limit (mom: 1 device; a second device on another IP must be refused)"
ip netns exec rc-cli python3 "$HERE/assertions.py" limits

log "browser-side diagnostic page logic (node, through AmneziaWG)"
if command -v node >/dev/null; then
  TOKEN="$(python3 -c 'import json,os;print(json.load(open(os.environ["VPNCTL_HOME"]+"/users.json"))["mom"]["diag_token"])')"
  ip netns exec rc-cli node "$HERE/page_runner.mjs" "$REPO/server/agent/diag_page.html" "http://203.0.113.10" "$TOKEN"
else
  log "node not found - page logic test skipped"
fi

log "agent health check (server-local + REALITY self-probes)"
VPN_AGENT_CONFIG="$GEN/agent.json" VPN_AGENT_STATE="$WORK/agentstate" \
  ip netns exec rc-srv python3 "$REPO/server/agent/vpn_agent.py" check --no-alerts | tee "$WORK/check.json"
VPN_AGENT_CONFIG="$GEN/agent.json" VPN_AGENT_STATE="$WORK/agentstate" \
  ip netns exec rc-srv python3 "$REPO/server/agent/vpn_agent.py" export > "$WORK/export.json"
python3 "$HERE/assertions.py" agent

log "revoking 'dad' and re-applying (hot reload)"
"${VPNCTL[@]}" user revoke dad --no-push >/dev/null
"${VPNCTL[@]}" server render s1 >/dev/null
kill "$XRAY_PID"; wait "$XRAY_PID" 2>/dev/null || true
start_server
ip netns exec rc-cli python3 "$HERE/assertions.py" phase2

log "dashboard render from exported data"
python3 - <<'EOF'
import json, os
from vpnctl.state import State
from vpnctl import dashboard
st = State.load()
ex = json.load(open(os.environ["WORK"] + "/export.json"))
p = dashboard.write(st, {"s1": ex}, {})
html = p.read_text()
assert "Field tests from real client devices" in html and "mom" in html and "awg" in html, "dashboard content"
print("dashboard OK:", p)
EOF
log "ALL E2E TESTS PASSED"
