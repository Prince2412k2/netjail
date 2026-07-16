# NetJail — Discovery Brief

_Source: PRD provided 2026-07-16. Greenfield project, initialized by org-init._

## Problem

Processes (AI agents, build tools, third-party binaries) make outbound network calls with
no easy way to (a) restrict where they can connect or (b) see where they try to connect.
Full sandboxes/containers are heavy and change the process's view of the filesystem and
user. NetJail solves the narrow slice: **outbound network policy + visibility only**, with
the host filesystem/user/env/binaries left untouched.

## Users & primary job

Developers/operators running an untrusted or telemetry-heavy process who want to allowlist
destinations and audit egress. Canonical use: `netjail run --allow api.anthropic.com -- some-cli`.

## Scope (MVP)

Included: Linux only; temporary network namespace per run; veth pair + host NAT for egress;
default-deny; domain allowlist with wildcard (`*.example.com`); DNS logging; connection
logging (JSON: timestamp/domain/ip/port/action); block visibility in terminal; YAML policy
files; three subcommands — `run`, `observe`, `validate`.

Excluded: Windows/macOS; TLS interception; GUI; multi-process monitoring; container-runtime
integration; inbound filtering; filesystem/user/process/syscall isolation.

## Success criteria (from PRD)

Running `netjail run --allow api.anthropic.com -- some-cli`:
1. Reaches approved endpoints. 2. Blocks unapproved endpoints. 3. Logs all attempts.
4. Introduces no filesystem/user isolation. 5. Cleans up the namespace on exit.

## Stack decision

**Go 1.26** (chosen at init). Rationale: static single binary, mature netlink/netns
libraries, straightforward privilege/capability handling, good CLI ergonomics. Likely deps
to justify in a plan: a netlink library (e.g. `vishvananda/netlink` + `netns`), an nftables
or iptables binding, a DNS library for the proxy, and a CLI/flag + YAML library.

## Open questions for the first feature spec

- Firewall backend: nftables (modern, preferred) vs iptables (ubiquitous) — or detect?
- DNS proxy: transparent redirect of :53 inside the netns to an in-process resolver, vs
  configuring the netns resolv.conf to point at the proxy. Which is more robust?
- Enforcement model: since allowlisting is by **domain** but the firewall works on **IP**,
  confirm the DNS-proxy-populates-allowed-IPs approach and how to handle IP churn / TTLs.
- `observe` mode: log-only with full egress allowed, or log-only through the same proxy?
- Privilege model: require root, or setuid/capabilities helper? Preflight check wording.

## Harness notes

Tool installs (the memory plugin, codegraph, mgrep) were **deferred** at user request — see
`the harness manifest` recheck list. Run org-init refresh to install when ready.
