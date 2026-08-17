# netjail

netjail runs an arbitrary process with **network isolation only** — the process keeps
the host filesystem, user, env, binaries, and terminal, but all outbound traffic is
routed through a real Linux network namespace where a local filtering proxy enforces a
host+path allowlist (default deny), intercepts TLS to filter HTTPS paths, and logs every
decision. Linux only. Not specific to any one program — `netjail run <anything>`.

Two backends live in this repo:

- **`netjail` / `netjaild` / `netjail-enter`** (`cmd/netjail`, `cmd/netjaild`,
  `cmd/netjail-enter`, `cmd/netsetup`) — the current one. A persistent network
  namespace + veth pair, host-side no-forward/no-NAT guards, and a userspace proxy
  (`netjaild`) that does HTTP/HTTPS/DNS filtering with TLS interception for path rules.
  This is what `make build` / `make install` produce.
- **`netjail-legacy` / `netjaild-legacy`** (`cmd/netjail-legacy`, `cmd/netjaild-legacy`)
  — the original cgroup v2 + nftables + DNS-proxy IP-allowlist design. Superseded: it
  runs in the *host* network namespace, so its containment does not survive its own
  firewall being flushed, and its allowlist is IP-granular so it cannot express path
  rules. Kept for reference; not built by the Makefile.

## Commands

- Build (current backend): `make build` (binaries land in `bin/`)
- Install (current backend): `make build && sudo make install && netjail install`
- Run locally: `netjail run <command...>` or `netjail shell` (needs the namespace up:
  `sudo systemctl enable --now netjail-net`)
- Verify containment: `netjail check` (add `sudo` for the nftables-reading assertions)
- Test: `make test` (single: `go test ./internal/cspolicy -run TestName`)
- Lint/format: `make fmt` and `make vet` (scoped to the current backend's packages)
- Legacy backend build: `go build -o bin/netjail-legacy ./cmd/netjail-legacy && go build
  -o bin/netjaild-legacy ./cmd/netjaild-legacy`

See `MANUAL.md` for full usage and `docs/netjail-design.md` for the architecture,
threat model, and every containment layer's rationale.

## Architecture (current backend)

target process → persistent netns (veth pair) → nftables in the namespace redirects
80/443/53 to a local proxy and default-drops everything else → the host independently
guarantees no forward/NAT for that veth, so flushing the namespace's own firewall does
not restore connectivity → `netjaild` (unprivileged, runs as the invoking user) decides
host+path allow/deny, terminating TLS with a locally generated CA so HTTPS paths can be
filtered → sanitized decisions (host, path, allow/deny, reason — never query strings,
bodies, or headers) go to a JSONL file and a unix socket that `netjail logs` streams.

## Conventions that differ from defaults

- The privileged surface is deliberately tiny: `netjail-enter` (`cmd/netjail-enter`)
  carries a file capability (`cap_sys_admin+ep`), takes no runtime configuration, and
  drops every capability before touching argv. Namespace/proxy paths it needs are
  compile-time constants, not arguments — don't make them configurable at runtime.
- Every resource created (netns, veth, nft table, generated CA, systemd unit) MUST be
  registered for teardown so a crash/signal path still cleans up — leaked namespaces
  are a top risk.
- The proxy is the single source of truth for host/path decisions; do not duplicate
  policy evaluation elsewhere (e.g. in `netjail check`'s probes — they call the same
  proxy, they don't re-implement its logic).
- Config/state paths must go through `internal/userdirs`, not `os.UserHomeDir()` or
  `$HOME` directly — under `sudo`, `$HOME` is root's, and code that reads it directly
  will silently look at the wrong user's policy/CA.
