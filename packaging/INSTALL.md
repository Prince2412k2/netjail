# Installing NetJail

NetJail is two binaries: `netjaild` (root daemon) and `netjail` (unprivileged CLI).
The daemon does all privileged cgroup/nftables/DNS-proxy work; the CLI talks to it
over a unix socket gated to the `netjail` group (FR-002).

## 1. Build

```sh
go build -o netjail   ./cmd/netjail
go build -o netjaild  ./cmd/netjaild
```

## 2. Create the `netjail` group

The daemon's socket is owned `root:netjail`, mode `0660` — only members of this
group may drive it.

```sh
sudo groupadd --system netjail
```

## 3. Install the binaries

```sh
sudo install -o root -g root -m 0755 netjail  /usr/local/bin/netjail
sudo install -o root -g root -m 0755 netjaild /usr/local/sbin/netjaild
```

## 4. Install and start the systemd unit

```sh
sudo install -o root -g root -m 0644 packaging/netjaild.service /etc/systemd/system/netjaild.service
sudo systemctl daemon-reload
sudo systemctl enable --now netjaild
sudo systemctl status netjaild
```

The daemon requires:
- root (it creates cgroups and programs nftables).
- A cgroup v2 unified hierarchy (the default on modern distros; if the host still
  boots cgroup v1, add `systemd.unified_cgroup_hierarchy=1` to the kernel command
  line).
- The `nft` binary on `PATH` (package `nftables`).

`netjaild` preflight-checks all three at startup and exits with an actionable error
if any are missing (FR-016).

## 5. Add yourself to the `netjail` group

```sh
sudo usermod -aG netjail "$USER"
```

Log out and back in (or start a new session) for the group membership to take
effect — `id` should list `netjail` afterward.

## 6. Verify

```sh
netjail ps
```

With `netjaild` stopped or before joining the group, `netjail` commands refuse to
proceed and print an actionable error (FR-003) instead of running the target
unprotected.

## Uninstall

```sh
sudo systemctl disable --now netjaild
sudo rm /etc/systemd/system/netjaild.service /usr/local/bin/netjail /usr/local/sbin/netjaild
sudo groupdel netjail
```
