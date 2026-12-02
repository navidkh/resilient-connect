#!/usr/bin/env bash
# Fetch/build the client and server binaries used by the end-to-end test into $DEST (default /opt/testbin).
# Versions are pinned to what the system is validated against.
set -Eeuo pipefail
DEST="${DEST:-/opt/testbin}"
XRAY_VERSION="${XRAY_VERSION:-v26.11.9}"
SINGBOX_VERSION="${SINGBOX_VERSION:-1.14.7}"
AWG_GO_VERSION="${AWG_GO_VERSION:-v0.2.19}"
AWG_TOOLS_VERSION="${AWG_TOOLS_VERSION:-v1.0.20260618-2}"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
mkdir -p "$DEST"

curl -fsSL -o "$tmp/xray.zip" "https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/Xray-linux-64.zip"
curl -fsSL -o "$tmp/xray.dgst" "https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/Xray-linux-64.zip.dgst"
[[ "$(sha256sum "$tmp/xray.zip" | awk '{print $1}')" == "$(awk -F'= ' '/SHA2-256/{print $2; exit}' "$tmp/xray.dgst")" ]]
unzip -o -q "$tmp/xray.zip" xray -d "$tmp" && install -m 755 "$tmp/xray" "$DEST/xray-${XRAY_VERSION#v}"

curl -fsSL -o "$tmp/sb.tgz" "https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/sing-box-${SINGBOX_VERSION}-linux-amd64.tar.gz"
tar -xzf "$tmp/sb.tgz" -C "$tmp" && install -m 755 "$tmp/sing-box-${SINGBOX_VERSION}-linux-amd64/sing-box" "$DEST/sing-box"

git clone -q --depth 1 -b "$AWG_GO_VERSION" https://github.com/amnezia-vpn/amneziawg-go "$tmp/awg-go"
(cd "$tmp/awg-go" && go build -o "$DEST/amneziawg-go" .)
git clone -q --depth 1 -b "$AWG_TOOLS_VERSION" https://github.com/amnezia-vpn/amneziawg-tools "$tmp/awg-tools"
make -s -C "$tmp/awg-tools/src" && install -m 755 "$tmp/awg-tools/src/wg" "$DEST/awg"
ls -la "$DEST"
