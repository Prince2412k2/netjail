# NetJail MVP-1 (Core) — Spec

_Date: 2026-07-16. Derives from the PRD, `docs/discovery/brief.md`, and
`docs/constitution.md`. Decisions confirmed by product owner across three rounds on
2026-07-16. This is **MVP-1**: the CLI + daemon that isolate a process's network and
enforce an IP-based egress allowlist while preserving the process's identity. Profiles
management and the dashboard are **MVP-2** (`2026-07-16-netjail-mvp2-dashboard.md`)._

## Context & confirmed decisions

- **Stack:** Go 1.26.
- **Isolation mechanism: cgroup v2, NOT network namespaces.** (Pivot confirmed
  2026-07-16.) The target is NOT moved into a namespace. Instead the daemon places the
  target's PID into a dedicated cgroup v2 and applies egress rules that match that cgroup.
  This means the target runs on the host's real network stack with its real PID, real
  parent (the invoking shell), real TTY, env, uid, and native signals — nothing is
  wrapped or reparented. There is **no netns, no veth, no NAT/masquerade, no setns, no
  user namespace.** Cgroup membership survives `exec` and is invisible to the process.
- **Firewall backend:** nftables only, using `socket cgroupv2` matching (kernel 6.8 ✓).
- **Enforcement is IP-only.** The allow-set is a set of IPv4 addresses (an nftables named
  set per run). Allowlist entries may be IPs (used directly) or domains (converted to IPs
  via the DNS proxy); there is no domain-level allow/deny decision in the enforcement path.
- **DNS→IP conversion model:** the daemon's DNS proxy sees the cgroup's DNS traffic
  because nftables redirects (`dnat`) the cgroup's port-53 traffic to the proxy. The proxy
  resolves upstream, logs it, and — for a query whose name matches an allowlisted
  domain/wildcard — adds the resolved IP(s) to that run's nftables allow-set (honoring
  TTL). This is what makes domain and wildcard entries work under IP-only enforcement.
  Caveat: DoH/DoT or hardcoded resolvers bypass the proxy; such traffic fails closed
  (blocked unless its IP is already allowed) — documented, safe behavior.
- **Process model:** the target remains a first-class, directly-signaled OS process
  (`ps` shows `some-cli` as a child of the invoking shell, not a `netjail` wrapper),
  keeping env, uid, TTY, and signals — a direct consequence of the cgroup model (no
  namespace juggling). See FR-001a/b.
- **Two binaries:**
  - `netjaild` — background daemon, **runs as root**, self-started via a systemd unit
    (`netjaild.service`, enabled at boot). Owns the cgroup lifecycle, nftables ruleset,
    DNS proxy, connection/visibility logging, all privileged operations, and a registry
    of launched processes for tracking + cleanup. Exposes a **group-gated** unix socket.
  - `netjail` — single unprivileged CLI (`run`, `observe`, `validate`, `ps`). For a run
    it sends the daemon a setup request (policy + its own PID via socket peer creds); the
    daemon creates the cgroup, moves the CLI's PID into it, installs rules, and replies
    "ready"; the CLI then **execs the target in place** (same PID, still in the cgroup).
- **Daemon is a hard precondition:** if `netjaild` is unreachable, `netjail` refuses to
  run anything (no partial/unprotected run). No CLI-side auto-start or sudo prompt.
- **Visibility is layered for robustness** (product priority: maximum detail):
  (1) DNS proxy gives per-cgroup IP→domain mapping — the primary hostname source;
  (2) nftables `NFLOG` gives every allow/block decision with IP/port;
  (3) an eBPF ClientHello parser adds TLS SNI/ALPN for raw-IP/DoH connects the DNS map
  can't explain — this layer is **spike-gated** (fall back to DNS-correlated hostnames
  for MVP-1 if the eBPF parse proves too fragile; finish in MVP-2). None of these ever
  change the (IP-based) enforcement decision. See FR-012a.

## User stories

### US-1 — Isolated, identity-preserving run with IP allowlist (P1)
As an operator, I run a process that may only reach approved IPs (or domains that resolve
to them), and it still behaves exactly like a normally-run process.
- **Independent test:** `netjail run --allow example.com -- curl https://example.com`
  succeeds; the same curl to a non-allowed host fails; during the run `ps` shows `curl`
  as a direct child of the invoking shell (same PID that `netjail` had), not under a
  lingering `netjail` process.
- Given an allowlist `[api.anthropic.com]`, When the target connects to a resolved IP of
  api.anthropic.com:443, Then it succeeds and is logged `allow`.
- Given the same allowlist, When the target connects to any other IP, Then it is dropped
  and logged `block`.
- Given a direct-IP allow entry `[160.79.104.10]`, When the target connects to that IP,
  Then it succeeds without any DNS involvement.
- Given a running target, When SIGINT/SIGTERM is sent to the `netjail run` invocation,
  Then the target receives that exact signal directly (no wrapper forwarding), and the
  daemon still tears the namespace down after the process exits.
- Given the run, When the target inspects its environment and uid, Then they are
  identical to the invoking user's (env vars and uid/gid preserved).

### US-2 — Audit egress (P1)
As an operator, I see where the process attempted to connect.
- **Independent test:** after a run, the log shows one structured record per connection
  attempt with timestamp, domain (if known), ip, port, action; blocked attempts appear as
  `BLOCK` lines in the terminal in real time.

### US-3 — Discover destinations non-interactively (P2)
As an operator, I discover where a binary tries to connect, safely, for scripting.
- **Independent test:** `netjail observe -- <bin>` runs with an empty allow-set (blocks
  everything), logs all attempts, and prints the distinct attempted destinations
  (IP + domain/SNI when known) to stdout on exit. Zero target payload leaves the host.

### US-4 — Validate policy input (P2)
As an operator, I validate a policy file before using it.
- **Independent test:** `netjail validate policy.yaml` exits 0 for a valid file, non-zero
  with a specific message for an invalid one.

### US-5 — See active runs (P3)
As an operator, I can see what netjail currently has running.
- **Independent test:** while a run is active, `netjail ps` lists its pid, binary, and the
  policy source; with none active it prints an empty list, not an error.

## Functional requirements

### Process model
- **FR-001a:** `netjail run` MUST result in the target occupying the PID of the invoking
  `netjail` CLI process itself (via `exec`, not fork+wait), so `ps`, job control, and
  direct signal delivery address the target. Before the exec, the CLI MUST have received
  daemon confirmation that its PID was placed in the run's cgroup and that egress rules
  are active — so no unprotected window exists between exec and enforcement.
- **FR-001b:** All per-run logging/monitoring that must outlive the exec (DNS proxy,
  connection logger, cgroup-empty watcher, eBPF programs) MUST run in `netjaild`, never in
  the CLI process (the CLI's image is replaced by the target).
- **FR-001c:** The target MUST NOT be moved into any network, mount, or user namespace;
  isolation is by cgroup membership only, so the process's network stack, PID, parent,
  TTY, and signal behavior are identical to running it without netjail.

### Daemon & IPC
- **FR-002:** `netjaild` MUST run as root and expose a local unix domain socket
  **gated to a dedicated `netjail` group** (socket owned `root:netjail`, mode `0660`);
  only members of that group may drive privileged operations. This group membership is
  the documented trust boundary. `netjail` (the CLI) MUST NOT require or request root.
- **FR-003:** `netjaild` MUST be started by systemd (`netjaild.service`, enabled), not by
  the CLI. The CLI MUST preflight-check the socket before any run/observe/ps; if
  unreachable it MUST refuse to proceed (never exec the target), and print an actionable
  error (how to start the service, how to join the `netjail` group). Exit non-zero.
- **FR-004:** `netjaild` MUST maintain a registry of tracked processes
  (`pid, binary, policy_source, cgroup_id, started_at`), and MUST tear down a process's
  cgroup + nft state and remove its entry when the cgroup empties (all pids exit) or the
  pid is confirmed gone.

### Cgroup & firewall
- **FR-005:** `netjaild` MUST create a dedicated cgroup v2 per run and move the
  requesting CLI's PID into it before enforcement, so the subsequently-exec'd target runs
  under that cgroup on the host's normal network stack (no netns/veth/NAT).
- **FR-006:** All outbound traffic from the run's cgroup MUST be denied by default; only
  IPs in the run's allow-set may egress (fail closed). Traffic from processes NOT in the
  cgroup MUST be unaffected.
- **FR-007:** The cgroup's DNS traffic MUST be redirected (nftables `dnat` on
  `socket cgroupv2` + port 53) to the daemon's DNS proxy, which resolves upstream, logs
  the lookup, and for a name matching an allowlisted domain/wildcard adds the resolved
  IP(s) to that run's nftables allow-set (respecting TTL). Direct-IP allow entries are
  added to the set at setup with no DNS.
- **FR-008:** Egress MUST be enforced with nftables using a `socket cgroupv2` match: from
  the run's cgroup, packets to allow-set IPs are accepted and all other outbound packets
  are dropped. The ruleset MUST be scoped so it cannot affect other processes' traffic.

### Policy input
- **FR-009:** The system MUST accept the allowlist via repeated `--allow <ip|domain>`
  flags and/or a `--policy <path>` YAML file (`allow:` list + `logging:` block),
  supporting: literal IPv4 addresses/CIDRs used directly, exact domains, and leading
  wildcards (`*.example.com`) resolved via the proxy. Sources present are merged (union).
  (Named/saved profiles are MVP-2; MVP-1 uses ad-hoc flags and one-off policy files.)

### Discovery / observe
- **FR-010:** `netjail observe -- <cmd>` MUST run with an empty allow-set (block all),
  full DNS + connection logging, and print the distinct attempted destinations to stdout
  on exit. No target payload leaves the host.

### Logging & visibility
- **FR-011:** The system MUST log every DNS lookup (domain, resolved IPs or failure).
- **FR-012:** The system MUST log every connection attempt as one JSON object per line
  with: RFC3339 timestamp, domain (if known from DNS, else empty), destination IP, port,
  action (`allow`|`block`). This is the enforcement decision record.
- **FR-012a:** Independent of the IP-based decision, the system MUST log the maximum
  available context per connection, via layered sources: (1) the DNS proxy's per-cgroup
  IP→domain map (primary hostname source); (2) nftables NFLOG decision records. It SHOULD
  additionally capture TLS SNI hostname + ALPN from the ClientHello via an eBPF program
  for raw-IP/DoH connections the DNS map cannot explain — this SNI layer is spike-gated
  (FR-012b). None of this changes the allow/block decision.
- **FR-012b:** The eBPF SNI/ALPN capture is subject to a spike gate: if a time-boxed
  spike shows it is too fragile or costly (kernel-version sensitivity, verifier limits),
  MVP-1 MUST fall back to DNS-correlated hostnames + NFLOG only, and SNI/ALPN capture
  moves to MVP-2. Either way MUST be documented; the fallback still satisfies "log where
  the process connected."
- **FR-013:** The system MUST print human-readable `ALLOW`/`BLOCK`/`DNS` lines to stderr
  in real time during `run`/`observe`, including the SNI hostname when it differs from
  the DNS-resolved domain.
- **FR-014:** While a target runs under `netjail run`, the system SHOULD show a persistent
  terminal indicator that netjail is active (e.g. terminal title `[netjail]`, restored on
  exit), without corrupting the target's own terminal output. (SHOULD — degrade silently
  where unsupported.)

### Lifecycle & safety
- **FR-015:** The system MUST tear down every created resource (namespace, veth, nftables
  table/rules, NAT rules, registry entry) when the tracked pid exits, on SIGINT/SIGTERM
  to the target, and on daemon-detected crash — no leaked resources.
- **FR-016:** `netjaild` MUST preflight-check for root/CAP_NET_ADMIN before any privileged
  operation and fail with an actionable error if missing.
- **FR-017:** The target MUST retain host filesystem, user (uid/gid), env, and binaries —
  only the network namespace is isolated.
- **FR-018:** The target's exit code MUST be `netjail`'s exit code (consequence of the
  FR-001a exec model).

## Success criteria

- **SC-001:** `netjail run --allow api.anthropic.com -- some-cli` lets the target reach
  api.anthropic.com's resolved IP and blocks all other destinations. (FR-005..008)
- **SC-002:** During/after a run, `ps`/`pgrep some-cli` shows `some-cli` directly in the
  invoking shell's lineage — no `netjail` process between them. (FR-001a)
- **SC-003:** Ctrl-C during `netjail run -- some-cli` reaches `some-cli` directly, and the
  namespace/nft state is gone within 1s of exit. (FR-001a, FR-015)
- **SC-004:** A `--allow <literal-ip>` run reaches that IP with zero DNS queries logged
  for it. (FR-007, FR-009)
- **SC-005:** Every connection attempt appears in the JSON log with all five fields
  populated (domain may be empty for direct-IP connects). (FR-012)
- **SC-006:** A blocked destination is visible as a `BLOCK` line in terminal output.
  (FR-013)
- **SC-007:** After the run exits (including Ctrl-C), no `netjail-*` cgroup or nftables
  table/set/rules remain, and `netjail ps` no longer lists it. (FR-015)
- **SC-013:** A process NOT launched by netjail (a normal process on the host) is
  completely unaffected during a run — its egress is neither blocked nor redirected.
  (FR-006, FR-008)
- **SC-008:** The target can read a host file the invoking user can read and reports the
  invoking user's uid; a chosen env var set before the run is visible inside it. (FR-017)
- **SC-009:** With `netjaild` stopped, `netjail run --allow x -- <cmd>` exits non-zero
  immediately with an actionable message and starts no target process. (FR-003)
- **SC-010:** A connection to a shared-IP/CDN host logs both the enforcement IP and the
  parsed SNI hostname. (FR-012a)
- **SC-011:** `netjail observe -- <bin>` prints attempted destinations while zero target
  payload reaches any external host. (FR-010)
- **SC-012:** `netjail validate` returns 0 for a valid policy and non-zero with a specific
  message for an invalid one. (FR-009 validation path)

## Out of scope (MVP-1 — deferred to MVP-2 or later)

- Named/saved profiles and profile CRUD (**MVP-2**).
- The `watch` interactive TUI (**MVP-2**).
- The dashboard (**MVP-2**).
- IPv6 egress (dropped, not filtered). Network/mount/user-namespace isolation (cgroup
  only). Filesystem/user/process/syscall isolation. TLS interception / payload inspection
  or SNI-based *blocking* (SNI is logged only). Inbound filtering. Windows/macOS.
  iptables fallback. Per-connection rate limits. Cross-host monitoring. CLI-side
  privilege escalation / daemon auto-start. Live-editing a running process's policy
  (fixed for the run's lifetime).

## Assumptions

- Host has `nft` with `socket cgroupv2` match support and cgroup v2 mounted (unified
  hierarchy) — both true on kernel 6.8. IPv6 egress is out of scope; IPv6 from the cgroup
  MUST be dropped (fail closed) rather than left unfiltered.
- IPv4 is sufficient for MVP.
- Upstream resolver reachable from the host (proxy forwards to host's configured DNS).
- Wildcards are leading-only (`*.example.com`); mid-pattern wildcards unsupported.
- **IP-only enforcement is intentional and its limitation is accepted:** a domain
  resolving to a shared/CDN IP grants that IP, so an unrelated domain on the same IP can
  also pass. This is a product decision (2026-07-16); mitigated only by SNI/ALPN logging
  (FR-012a) for visibility, and the user-facing docs/`--help` MUST state this plainly.
- Socket at `/run/netjail/netjaild.sock`, owned `root:netjail`, mode `0660`.
- `netjaild.service` (systemd unit) ships with the daemon and is the install/start path;
  the plan MUST include the unit file + install step, not just the binary.
- Log sink defaults to `~/.local/state/netjail/<pid>.jsonl` plus the stderr mirror; a
  `--log <path>` flag may override (informed guess, not a blocker).

## Open clarifications

None outstanding.
