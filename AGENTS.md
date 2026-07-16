# NetJail

NetJail runs an arbitrary process with **network isolation only** — the process keeps
host filesystem, user, env, and binaries, but all outbound traffic is routed through a
controlled network namespace where NetJail enforces a domain allowlist (default deny),
logs DNS lookups and connection attempts, and cleans the namespace up on exit. Linux only.

## Commands

- Build: `go build ./...` (binary: `go build -o netjail ./cmd/netjail`)
- Run locally: `sudo ./netjail run --allow api.anthropic.com -- <cmd>` (needs CAP_NET_ADMIN)
- Test: `go test ./...` (single: `go test ./internal/policy -run TestName`)
- Lint/format: `gofmt -l -w .` and `go vet ./...`

## Architecture

target process → network namespace (veth pair, host NAT) → DNS proxy resolves + logs
lookups → policy engine matches domain against allowlist (exact + wildcard) → firewall
(nftables) permits allowed dest IPs, drops the rest → internet. Connection logger records
timestamp/domain/ip/port/action as JSON. Namespace + veth + NAT rules torn down on exit.

## Conventions that differ from defaults

- Requires root / CAP_NET_ADMIN + CAP_NET_RAW; guard privileged syscalls behind a clear
  preflight check with an actionable error, never a bare permission panic.
- Every resource created (netns, veth, nft table, iptables/nat rule) MUST be registered
  for teardown so a crash/signal path still cleans up — leaked namespaces are a top risk.
- DNS proxy is the source of truth for domain→IP mapping used by the firewall; do not
  resolve domains in two places.
