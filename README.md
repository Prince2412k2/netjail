# NetJail

Run a process with **network isolation only** — outbound egress controlled by an
allowlist, everything logged — while the process keeps the host filesystem, user, env,
binaries, PID, terminal, and signals. Linux only.

> **Two backends.** The original cgroup backend is documented below. A second,
> stronger backend — a real network namespace with a filtering proxy, HTTPS path
> rules and hot-reloadable policy — ships alongside it as `netjail`. See
> **[docs/netjail-design.md](docs/netjail-design.md)**.
>
> The difference matters: the cgroup backend runs in the *host* network namespace,
> so flushing one nftables table restores full Internet access, and its DNS-driven
> IP allowlist cannot express per-path rules. The netns backend keeps three of its
> five containment layers on the host precisely so that deleting the sandbox's own
> firewall is not enough. It will replace this one once it has run long enough to
> be trusted.
>
> ```bash
> netjail run some-cli          # an AI coding agent, sandboxed
> netjail shell           # a sandboxed shell
> netjail logs            # watch what it reaches for
> ```

```bash
netjail run --allow api.anthropic.com --allow github.com -- some-cli
```

## How it works

NetJail does **not** put your process in a container or a network namespace. A root
daemon (`netjaild`) places the process into a **cgroup v2** and installs **nftables**
rules that filter that cgroup's egress; the process otherwise runs completely normally
(same PID, parent shell, TTY, env, uid — `ps` shows `some-cli`, not a wrapper).

```
netjail run ... -- some-cli
   └─ CLI asks netjaild (over a group-gated unix socket) to sandbox its own PID
      └─ daemon: cgroup + nftables allow-set + DNS proxy, then replies "ready"
   └─ CLI execs some-cli in place (same PID); cgroup membership survives exec
```

- **Enforcement is IP-based.** The nftables allow-set holds IPv4 addresses. Domain and
  wildcard allow entries are a convenience: the daemon's DNS proxy resolves them and adds
  the resulting IPs to the allow-set (honoring TTL). Literal IPs/CIDRs are added directly.
- **Default deny, fail closed.** Anything not in the allow-set is dropped and logged.
- **The daemon must be running** (`systemctl start netjaild`); the CLI never runs as root
  and refuses to start a target if the daemon is unreachable.

## Commands

```bash
netjail run [--allow <ip|cidr|domain>]... [--policy file] [--log path] -- <cmd> [args]
netjail observe -- <cmd>          # block-all + log; prints attempted destinations
netjail validate <policy.yaml>    # check a policy file
netjail ps                        # list currently-tracked runs
```

Policy file:

```yaml
allow:
  - api.anthropic.com
  - "*.githubusercontent.com"
  - 10.0.0.0/8
logging:
  dns: true
  connections: true
```

Connection log: one JSON object per line at `/run/netjail/logs/<runID>.jsonl`
(timestamp, domain, ip, port, action, sni, alpn, run_id).

## Install

See `packaging/INSTALL.md`. In short: install `nftables`, create the `netjail` group,
install `netjail` + `netjaild`, add your user to `netjail`, `systemctl enable --now
netjaild`.

## Honest limitations (read this)

- **IP-based enforcement is coarse for shared hosting.** Because the firewall matches
  IPs, a *blocked* domain that shares a CDN/anycast IP with an *allowed* domain may be
  reachable. NetJail is egress **control + visibility**, not an airtight guarantee for
  CDN-fronted destinations. The connection log records as much detail as it can so you
  can spot this.
- **DNS-over-HTTPS / hardcoded resolvers bypass the domain→IP mapping.** NetJail learns
  which IPs a domain maps to by watching the process's DNS (redirected to its proxy). If
  a process does its own DoH/DoT or hits a hardcoded resolver, NetJail never sees those
  lookups, so an *allowed domain* reached that way will be **blocked** (fail closed —
  safe, but can be surprising). Diagnosis: a `BLOCK` entry with no matching `DNS` line in
  the log means the app resolved out-of-band.
- **`/etc/hosts` (and other nsswitch non-DNS sources) bypass the domain→IP mapping.**
  Name resolution via `files` (i.e. `/etc/hosts`) happens before DNS, so netjail's proxy
  never sees it — same effect as the DoH case above. A host mapped in `/etc/hosts` to an
  IP that isn't in your allow-set is blocked (fail closed); if it maps to loopback it's
  allowed (loopback always is). Allow such destinations by their real IP if needed.
- **IPv6 egress is not supported** and is dropped (fail closed), not filtered.
- **No filesystem, user, process, or syscall isolation.** By design — network only.
- **SNI/ALPN logging is not yet populated** (the `sni`/`alpn` fields exist but are
  empty). Connections are labeled by domain via DNS correlation; on-the-wire SNI capture
  (eBPF) lands in MVP-2. See `docs/specs/2026-07-16-netjail-mvp1-core.md` FR-012b.

## Status

MVP-1 (core: cgroup enforcement, DNS→IP allow-set, logging, `run`/`observe`/`validate`/
`ps`). Profiles, an interactive `watch` TUI, and a dashboard are MVP-2
(`docs/specs/2026-07-16-netjail-mvp2-dashboard.md`).
