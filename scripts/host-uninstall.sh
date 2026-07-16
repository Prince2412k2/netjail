#!/usr/bin/env bash
# Fully remove NetJail from this host. Leaves your repo untouched.
set -u
sudo systemctl disable --now netjaild 2>/dev/null
sudo rm -f /etc/systemd/system/netjaild.service /usr/local/bin/netjail /usr/local/sbin/netjaild
sudo systemctl daemon-reload 2>/dev/null
sudo pkill -x netjaild 2>/dev/null
# drop any leftover per-run state (there should be none if runs exited cleanly)
sudo nft list tables 2>/dev/null | awk '/netjail/{print $2, $3}' | while read f t; do sudo nft delete table "$f" "$t"; done
sudo rm -rf /run/netjail
ls /sys/fs/cgroup/netjail >/dev/null 2>&1 && sudo find /sys/fs/cgroup/netjail -mindepth 1 -type d -exec rmdir {} + 2>/dev/null; sudo rmdir /sys/fs/cgroup/netjail 2>/dev/null
sudo groupdel netjail 2>/dev/null
echo "NetJail removed from host (group, binaries, unit, /run/netjail, nft tables)."
