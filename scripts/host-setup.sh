#!/usr/bin/env bash
# Set up NetJail on THIS machine (your real host). Idempotent. Run from the repo root.
# Requires: sudo, cgroup v2 (default on modern Ubuntu), a kernel with nft socket
# cgroupv2 matching (5.13+; you have 6.8). Installs nftables if missing.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$REPO/bin"

echo "== 1. checks =="
[ "$(stat -fc %T /sys/fs/cgroup)" = "cgroup2fs" ] || { echo "cgroup v2 not mounted at /sys/fs/cgroup — aborting"; exit 1; }
command -v nft >/dev/null || { echo "installing nftables..."; sudo apt-get update -qq && sudo apt-get install -y nftables; }
echo "kernel: $(uname -r); nft: $(nft --version)"

echo "== 2. netjail group + your membership =="
sudo groupadd -f netjail
sudo usermod -aG netjail "$USER"
echo "added $USER to netjail (you must open a NEW shell / re-login for it to take effect)"

echo "== 3. install binaries =="
[ -x "$BIN/netjail" ] && [ -x "$BIN/netjaild" ] || { echo "binaries missing in $BIN — build with: CGO_ENABLED=0 go build -o bin/netjail ./cmd/netjail && CGO_ENABLED=0 go build -o bin/netjaild ./cmd/netjaild"; exit 1; }
sudo install -m 0755 "$BIN/netjail"  /usr/local/bin/netjail
sudo install -m 0755 "$BIN/netjaild" /usr/local/sbin/netjaild
echo "installed /usr/local/bin/netjail and /usr/local/sbin/netjaild"

echo "== 4. systemd unit =="
sudo cp "$REPO/packaging/netjaild.service" /etc/systemd/system/netjaild.service
# point the unit at the installed path
sudo sed -i 's#^ExecStart=.*#ExecStart=/usr/local/sbin/netjaild#' /etc/systemd/system/netjaild.service
sudo systemctl daemon-reload
sudo systemctl enable --now netjaild
sleep 1
sudo systemctl --no-pager --lines=3 status netjaild || true
[ -S /run/netjail/netjaild.sock ] && echo "OK: daemon socket up" || { echo "daemon did not start — check: journalctl -u netjaild"; exit 1; }

echo
echo "DONE. Open a NEW terminal (for the netjail group), then try:"
echo "  netjail run --allow example.com -- curl -sI https://example.com | head -1"
