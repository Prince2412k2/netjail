# NetJail MVP-1 — Implementation Plan

_Plan for `docs/specs/2026-07-16-netjail-mvp1-core.md`. Authored by the lead (opus) for
execution by junior implementers (sonnet), one task per agent, reviewed per task._

---

## 0. Orientation — read this before any task

**What we are building, in one paragraph.** NetJail lets you run a program (say `some-cli`)
so it can only make outbound network connections to destinations you approved, and logs
everything it tries to reach. It is Linux-only, Go. It is two programs: a **daemon**
(`netjaild`, runs as root) that does all the privileged network/firewall work, and a
**CLI** (`netjail`, unprivileged) that you actually type commands into. The CLI asks the
daemon to set things up, then *becomes* your target program.

**The key trick — how the target stays "natural".** We do NOT put the program in a
container or a network namespace. Instead the daemon puts the program's process into a
**cgroup v2** (a kernel grouping of processes) and installs **nftables** firewall rules
that say "for processes in this cgroup, only allow packets to these IPs, drop the rest."
The program keeps its real PID, its real parent (your shell), its terminal, its
environment — because we never moved or wrapped it. We only tagged it with a cgroup, which
is invisible to the program and survives `exec`.

**The flow of a `netjail run --allow example.com -- curl https://example.com`:**
1. CLI parses args and the allowlist.
2. CLI connects to the daemon's unix socket and sends a "setup" request: the allowlist +
   "my PID is X" (the daemon reads the real PID from the socket's peer credentials, so the
   CLI can't lie).
3. Daemon: creates a cgroup, moves PID X into it, creates an nftables table with an
   (initially IP-only) allow-set, adds a rule redirecting this cgroup's DNS (port 53) to
   the daemon's DNS proxy, adds "allow to allow-set / drop everything else" rules,
   registers the run, and replies "ready".
4. CLI receives "ready" and calls `exec("curl", ...)`. The CLI process image is replaced
   by curl — same PID X, still in the cgroup, now firewalled.
5. curl resolves `example.com`: its DNS goes (via the nft redirect) to the daemon's DNS
   proxy, which resolves it, logs it, sees `example.com` is allowed, and adds the
   resolved IP to the allow-set. curl then connects to that IP → allowed. Any other IP →
   dropped and logged as BLOCK.
6. When curl exits, the cgroup becomes empty; the daemon notices, tears down the nftables
   rules and cgroup, and removes the registry entry.

**Why two binaries and a socket?** Creating cgroups and programming nftables needs root.
We do NOT want the CLI to be root (you run it as yourself). So root lives entirely in the
daemon, and the CLI talks to it over a unix socket that only members of a `netjail` group
may use.

**Enforcement is IP-only.** The firewall only understands IP addresses. Domains in your
allowlist are a convenience: the DNS proxy converts them to IPs at resolve time and adds
those IPs to the allow-set. There is deliberately no domain-level firewall decision. This
has a known limitation (a domain sharing a CDN IP with an allowed domain can slip
through) — that is an accepted product decision; we just log as much detail as we can.

**Read the spec.** Every task below references requirement IDs like `FR-008` and success
criteria like `SC-003`. The spec (`docs/specs/2026-07-16-netjail-mvp1-core.md`) is the
source of truth. If this plan and the spec disagree, stop and flag it — do not guess.

**House rules for every task (constitution + no-slop):**
- Go 1.26, standard library first. A new third-party dependency needs a one-line
  justification in your PR and must be a well-maintained, pinned module.
- Every package you build ships with unit tests for its acceptance criteria. Pure-logic
  packages (policy, sniff, logging) must have high coverage and need no root to test.
- Privileged code paths must preflight-check and fail with an *actionable* error, never a
  bare panic or a raw errno.
- Match the surrounding code's style. No decorative comments, no "AI voice". Comment only
  the surprising things.
- Do not invent scope. If a requirement is ambiguous, implement the smallest thing that
  satisfies the FR and note the assumption in your PR.

---

## 1. Global constraints (apply to all tasks)

- **Module path:** `github.com/gateway/netjail` (adjust if the user specifies otherwise —
  ask before assuming a different path).
- **Repo layout (authoritative — build exactly this):**
  ```
  cmd/netjail/        CLI entrypoint (package main)
  cmd/netjaild/       daemon entrypoint (package main)
  internal/api/       SHARED contract: IPC message types, enums, interfaces (Task 1)
  internal/policy/    allowlist parse/validate/match (Task 2)
  internal/sniff/     TLS ClientHello SNI/ALPN parser (Task 3)
  internal/logevent/  log record types, JSONL sink, terminal printer (Task 4)
  internal/ipc/       unix-socket server + client, framing, peer-creds, group gate (Task 5)
  internal/firewall/  nftables ruleset programming (Task 6)
  internal/cgroup/    cgroup v2 create/join/watch/teardown (Task 7)
  internal/registry/  tracked-process registry + cleanup (Task 8)
  internal/dnsproxy/  DNS proxy: resolve, log, program allow-set (Task 9)
  internal/runner/    CLI-side run logic: preflight, request, exec (Task 10, used by cmd/netjail)
  internal/daemon/    daemon orchestration wiring everything (Task 11, used by cmd/netjaild)
  packaging/          netjaild.service systemd unit, install notes (Task 11)
  ```
- **The `internal/api` package is the seam.** It contains ONLY types and interfaces, no
  logic. Task 1 defines it and freezes it. Every other package imports `api` and codes
  against its interfaces, which is what lets Tasks 2–9 run fully in parallel without
  touching each other's files.
- **No task edits another task's package.** If you think you need to, stop and flag it —
  the seam in `api` is probably missing something, which is a lead decision.
- **Errors:** wrap with `fmt.Errorf("...: %w", err)`; sentinel errors for conditions
  callers branch on. Actionable messages for user-facing failures.
- **Context:** privileged/long-running operations take a `context.Context` for cancel.
- **Testing without root:** anything requiring root (cgroup/nftables/daemon integration)
  guards its integration tests with a helper that `t.Skip`s when `os.Geteuid() != 0`, so
  `go test ./...` stays green for everyone. Unit-testable logic must be separated from the
  syscalls so it can be tested unprivileged.

---

## 2. Dependency graph & parallel waves

```
                    ┌─────────────────────────────┐
   WAVE 0 (solo)    │ Task 1: api contract + scaffold │   BLOCKS EVERYTHING
                    └──────────────┬──────────────┘
                                   │ (freeze the seam)
        ┌──────────┬──────────┬────┴─────┬──────────┬──────────┬──────────┐
 WAVE 1 │ Task 2   │ Task 3   │ Task 4   │ Task 5   │ Task 6   │ Task 7   │ Task 8
 (all   │ policy   │ sniff    │ logevent │ ipc      │ firewall │ cgroup   │ registry
 parallel)         │          │          │          │(nftables)│          │
        └────┬─────┴────┬─────┴────┬─────┴────┬─────┴────┬─────┴────┬─────┴────┬────┘
             │          │          │          │          │          │          │
             ▼          ▼          ▼          ▼          ▼          ▼          ▼
        ┌─────────────────────────────┐   ┌──────────────────────────────────────┐
 WAVE 2 │ Task 9: dnsproxy            │   │ Task 10: CLI (runner + cmd/netjail)   │
 (parallel) (needs 2,4,6-iface)      │   │ (needs 1,2,5)                          │
        └──────────────┬──────────────┘   └────────────────┬─────────────────────┘
                       └───────────────┬───────────────────┘
                                       ▼
                    ┌──────────────────────────────────────┐
 WAVE 3 (solo)      │ Task 11: daemon wiring + systemd       │ (needs 5,6,7,8,9)
                    └──────────────────┬───────────────────┘
                                       ▼
                    ┌──────────────────────────────────────┐
 WAVE 4 (solo)      │ Task 12: end-to-end verify under root  │ (needs everything)
                    │ + SNI eBPF spike-gate + docs honesty   │
                    └──────────────────────────────────────┘
```

**Parallelism summary:** After Task 1, seven tasks (2–8) run at once. Then two (9, 10)
run at once. Then serial integration (11) and verification (12). The critical path is
1 → (6 or 7) → 9/11 → 12, i.e. ~4 sequential "depths" despite 12 tasks.

---

## 3. Task 1 — `api` contract + repo scaffold  ⟨WAVE 0, do first, alone⟩

**Why this task exists / what to keep in your head:** Everyone else builds against the
types you define here. Your job is to write the *shapes* (structs, enums, interfaces) that
describe how the pieces talk, plus a compiling skeleton, so the other seven tasks never
have to touch each other. Get the seam right and the rest parallelizes cleanly; get it
wrong and everyone blocks on you. When unsure about a field, add it — a slightly rich
contract is cheaper than a mid-project reshuffle.

**Files to create:**
- `go.mod` (module `github.com/gateway/netjail`, go 1.26), `go.sum`.
- `internal/api/messages.go` — IPC request/response types.
- `internal/api/policy.go` — the policy/allow-entry types (shared shape only; parsing
  lives in Task 2, which returns these).
- `internal/api/events.go` — the log event types (shared shape; sinks live in Task 4).
- `internal/api/ports.go` — the interfaces (the "ports") each subsystem implements.
- `cmd/netjail/main.go`, `cmd/netjaild/main.go` — minimal `func main(){}` stubs that
  compile (wired in Tasks 10/11).
- `internal/api/doc.go` — a short package comment stating "types + interfaces only, no
  logic; this is the frozen seam."

**Contract to define (this is the spec of the seam — implement these precisely):**
```go
package api

// ---- policy (shapes; Task 2 produces/validates these) ----
type EntryKind int
const ( EntryIP EntryKind = iota; EntryCIDR; EntryDomain; EntryWildcard )
type AllowEntry struct { Raw string; Kind EntryKind }  // e.g. Raw:"*.x.com",Kind:EntryWildcard
type Logging struct { DNS bool; Connections bool }
type Policy struct { Allow []AllowEntry; Logging Logging }

// ---- IPC messages (Task 5 transports these; Task 10 sends, Task 11 handles) ----
type SetupRequest struct {
    Policy   Policy
    Binary   string   // argv[0] of the target, for the registry/logs
    Mode     RunMode  // Enforce (run) or ObserveOnly (observe = empty allow-set)
}
type RunMode int
const ( ModeEnforce RunMode = iota; ModeObserve )
type SetupResponse struct {
    RunID    string   // opaque id for this run
    CgroupID string   // for diagnostics
    Err      string   // non-empty => setup failed, CLI must NOT exec
}
type PSRequest struct{}
type PSResponse struct { Runs []TrackedProc }
type TrackedProc struct { PID int; Binary, PolicySource, RunID string; StartedAtUnix int64 }
// Envelope for framing (Task 5 owns encoding; keep it simple: type tag + JSON body).
type MsgType int
const ( MsgSetup MsgType = iota; MsgSetupResp; MsgPS; MsgPSResp; MsgError )

// ---- events (Task 4 formats/sinks these; producers: dnsproxy, firewall log reader) ----
type ConnEvent struct {
    TimeUnixNano int64
    Domain       string // from DNS map; "" if unknown
    SNI          string // Task 3/12; "" if not captured
    ALPN         string
    IP           string
    Port         int
    Action       string // "allow" | "block"
    RunID        string
}
type DNSEvent struct { TimeUnixNano int64; Domain string; IPs []string; Err string; RunID string }

// ---- ports (interfaces each subsystem implements; lets others code against mocks) ----
// AllowSet is what the DNS proxy calls to grant IPs (implemented by Task 6 firewall).
type AllowSet interface { Add(runID string, ip string, ttlSeconds int) error }
// Matcher decides if a resolved name is allowlisted (implemented by Task 2 policy).
type Matcher interface { Matches(name string) bool }
// EventSink receives conn/dns events (implemented by Task 4 logevent).
type EventSink interface { Conn(ConnEvent); DNS(DNSEvent) }
```
> Freeze note: keep bodies as data + interfaces only. Do NOT add imports beyond stdlib.
> If a downstream task needs a field/method that isn't here, that's a lead decision —
> the requester flags it, lead updates `api`, everyone re-pulls. Don't fork the seam.

**Done when:** `go build ./...` and `go vet ./...` pass; `internal/api` has zero non-stdlib
imports and zero logic; the two `main` stubs compile; a one-paragraph `doc.go` explains the
seam rule. No tests needed here (there's no behavior yet), but add a trivial
`messages_test.go` that JSON-round-trips a `SetupRequest` to lock the wire shape.

---

## 4. Task 2 — `internal/policy`  ⟨WAVE 1, parallel⟩

**Context:** You own turning user input (`--allow` flags and YAML files) into a validated
`api.Policy`, and deciding at DNS time whether a queried name is allowed (the `Matcher`).
Pure logic, no root, no network. This is the most testable package in the project — treat
tests as the spec.

**Implements:** `api.Matcher`. **Depends on:** `api` types only.

**Build:**
- `Parse(entries []string) (api.Policy, error)` — classify each string into `EntryIP`,
  `EntryCIDR`, `EntryDomain`, or `EntryWildcard`; reject garbage with a specific error
  naming the bad entry.
- `LoadFile(path string) (api.Policy, error)` — parse YAML (`allow:` list + `logging:`
  block). Use `gopkg.in/yaml.v3` (pinned) — justify in PR (stdlib has no YAML).
- `Validate(p api.Policy) error` — the shared routine `netjail validate` calls (FR-009
  validation path, SC-012). Domain syntax, wildcard is leading-only (`*.example.com`, not
  `a.*.com` or bare `*`), CIDR parses, IP parses.
- `Merge(sets ...api.Policy) api.Policy` — union for `--allow` + `--policy` (dedupe).
- `NewMatcher(p api.Policy) api.Matcher` — `Matches(name)` true if name equals an
  `EntryDomain` or matches an `EntryWildcard` (leading-label wildcard: `*.x.com` matches
  `a.x.com` and `a.b.x.com` but NOT `x.com`). IP/CIDR entries are not names — the Matcher
  ignores them (they go straight to the allow-set at setup, per FR-007).

**Tests (table-driven):** valid/invalid IPs, CIDRs, domains, wildcards; wildcard match
matrix (apex excluded, multi-label sub included); merge dedupe; `LoadFile` on a good and a
malformed YAML; `Validate` returns specific messages. No root, no network.

**Done when:** `go test ./internal/policy/...` green with the matrix above; `Validate`
error messages name the offending entry.

---

## 5. Task 3 — `internal/sniff`  ⟨WAVE 1, parallel⟩

**Context:** Given the first bytes of a TLS connection (a ClientHello), extract the SNI
server name and ALPN protocol list. Pure byte-parsing, no network, no root. This feeds the
"maximum detail" logging (FR-012a). It is used by the eBPF layer in Task 12; building it
now as a standalone, unit-tested parser de-risks that.

**Depends on:** nothing (stdlib only). **Implements:** a plain function, no `api` iface.

**Build:** `ParseClientHello(b []byte) (sni string, alpn []string, err error)` — parse the
TLS record header + handshake ClientHello, walk extensions, pull `server_name` (type 0)
and `application_layer_protocol_negotiation` (type 16). Return a sentinel error for
"not a ClientHello" / "truncated" so callers can ignore gracefully.

**Tests:** hand-craft or capture real ClientHello byte slices (include one with SNI+ALPN,
one SNI-only, one truncated, one non-TLS). Keep fixtures as hex in the test file. Fuzz the
parser (`FuzzParseClientHello`) — it must never panic on arbitrary input.

**Done when:** parses real ClientHello fixtures correctly; fuzz target runs clean; never
panics on malformed input.

---

## 6. Task 4 — `internal/logevent`  ⟨WAVE 1, parallel⟩

**Context:** You own how events become (a) one-JSON-object-per-line records on disk
(FR-012) and (b) colored `ALLOW`/`BLOCK`/`DNS` lines on the terminal in real time
(FR-013). You implement `api.EventSink`.

**Depends on:** `api` types. **Implements:** `api.EventSink`.

**Build:**
- `NewJSONLSink(w io.Writer) api.EventSink` — writes each `ConnEvent`/`DNSEvent` as one
  JSON line (RFC3339 timestamp derived from the `*UnixNano` field). Concurrency-safe
  (mutex; events arrive from multiple goroutines).
- `NewTermSink(w io.Writer, color bool) api.EventSink` — human lines, e.g.
  `ALLOW api.anthropic.com 160.79.104.10:443` / `BLOCK <sni-or-ip>:443` / `DNS example.com → 1.2.3.4`.
  Include SNI when it differs from Domain (FR-013). Detect non-TTY → no color.
- `MultiSink(...api.EventSink) api.EventSink` — fan out to JSONL + terminal at once.
- A `--log <path>` default helper: `DefaultLogPath(pid int) string` →
  `~/.local/state/netjail/<pid>.jsonl` (create dirs).

**Tests:** JSONL output round-trips back into the event struct with all 5 conn fields;
timestamp formatting; term formatting snapshots (allow/block/dns, with & without SNI);
MultiSink writes to both; concurrent writes don't interleave (run with `-race`).

**Done when:** `go test -race ./internal/logevent/...` green; JSONL matches FR-012 field
set exactly.

---

## 7. Task 5 — `internal/ipc`  ⟨WAVE 1, parallel⟩

**Context:** The daemon and CLI talk over a unix domain socket. You own the socket
lifecycle, message framing, the **security gate** (only `netjail`-group members may
connect), and reading the client's **real PID/uid** from kernel-provided peer credentials
(so the client can't lie about which PID to sandbox). This is a security-sensitive task —
the socket is the door to a root daemon.

**Depends on:** `api` (message types). **Used by:** Task 10 (client), Task 11 (server).

**Build:**
- `Listen(path string) (*Server, error)` — create the socket at `path`
  (`/run/netjail/netjaild.sock`), set owner `root:netjail`, mode `0660` (FR-002). Clean up
  a stale socket file first. Return errors if the `netjail` group doesn't exist (actionable
  message).
- `Server.Serve(ctx, handler)` where `handler` sees each request AND the peer credentials:
  `type PeerCred struct { PID, UID, GID int }` obtained via `SO_PEERCRED` (`unix.GetsockoptUcred`).
- Framing: length-prefixed frames, each = `MsgType` tag + JSON body (keep it dead simple;
  document it). Provide `Encode`/`Decode` helpers.
- `Dial(path string) (*Client, error)` + typed round-trip helpers:
  `Client.Setup(api.SetupRequest) (api.SetupResponse, error)`, `Client.PS() (api.PSResponse, error)`.
- `Ping(path string) error` — the CLI preflight (FR-003): is the daemon reachable? Distinguish
  "socket missing / connection refused" (daemon down) from "permission denied" (not in
  group) with different actionable errors.

**Tests:** round-trip each message type over a socketpair/temp socket; framing handles
partial reads and multiple messages per stream; `Ping` returns the right classified error
when the socket is absent vs. permission-denied (simulate with a mode-000 socket). Peer-cred
reading tested in an integration test (needs two processes) — guard with skip if not
feasible in CI, but unit-test the parsing logic.

**Done when:** `go test -race ./internal/ipc/...` green; socket perms verified in a
root-gated test; error classification correct.

---

## 8. Task 6 — `internal/firewall` (nftables)  ⟨WAVE 1, parallel⟩

**Context:** You program the actual firewall. Per run, you create an nftables table with:
a named IPv4 set (the allow-set), a rule redirecting the run's cgroup DNS to the proxy, a
rule accepting cgroup traffic to allow-set IPs, an NFLOG rule so connection decisions are
logged, and a default drop for the cgroup (including IPv6 → drop). You implement
`api.AllowSet` (the DNS proxy adds IPs through you). This is root-only; structure the code
so rule *construction* is unit-testable without applying it.

**Depends on:** `api` (`AllowSet`). **Used by:** Task 9 (adds IPs), Task 11 (lifecycle).

**Decision — how to talk to nftables:** prefer the pure-Go `github.com/google/nftables`
library (netlink, no shelling out) — justify + pin in PR. If the `socket cgroupv2` matcher
is awkward via that library during your spike, fall back to rendering an `nft -f` ruleset
string and running `nft` (document which you chose and why). Either way, isolate the choice
behind your package's functions.

**Build:**
- `Setup(runID string, cgroupPath string, dnsProxyAddr string, mode api.RunMode) (*Handle, error)`
  — create table `inet netjail_<runID>` with:
  - set `allow4 { type ipv4_addr; flags interval; }`
  - chain `out { type filter hook output priority 0; }` with, matched to this cgroup via
    `socket cgroupv2 level N "<path>"`:
    - udp/tcp dport 53 → dnat/redirect to `dnsProxyAddr` (FR-007)
    - ip daddr @allow4 → accept (FR-008)
    - meta nfproto ipv6 → drop (IPv6 fail-closed)
    - log prefix "netjail_<runID> " group <N>  (NFLOG for connection logging)
    - drop (default deny, FR-006)
  - In `ModeObserve`, the allow4 set stays empty and never gets IPs added → everything is
    logged then dropped (FR-010).
- `Handle.Add(runID, ip, ttl)` — implements `api.AllowSet`; add an element to `allow4`
  (with a timeout = ttl so stale IPs expire).
- `Handle.Teardown()` — delete the table + all its rules/sets (must be idempotent; called
  on cleanup and on crash recovery).
- `RenderOnly(...)` — return the ruleset representation WITHOUT applying, for unit tests.

**Tests:** unit-test `RenderOnly` output for enforce vs observe (correct chains, cgroup
match present, default drop present, IPv6 drop present). Root-gated integration test:
Setup → Add an IP → assert `nft list ruleset` contains the element → Teardown → assert
table gone. Skip integration when not root.

**Done when:** unit tests on rendered rules green; root-gated integration proves apply +
add + teardown; teardown is idempotent (calling twice is not an error).

---

## 9. Task 7 — `internal/cgroup`  ⟨WAVE 1, parallel⟩

**Context:** You own the cgroup v2 lifecycle: make a cgroup for a run, move a PID into it,
detect when it becomes empty (so the daemon can clean up), and remove it. This is what
makes the process "tracked" without wrapping it. Root-only for create/move; structure so
path logic is unit-testable.

**Depends on:** nothing beyond stdlib + `golang.org/x/sys/unix`. **Used by:** Task 11;
its cgroup path string is passed to Task 6.

**Build:**
- Detect the unified cgroup v2 mount (usually `/sys/fs/cgroup`). Error actionably if the
  host is cgroup v1-only (FR — fail with a clear message).
- `Create(runID string) (*Group, error)` — make `/<mount>/netjail/<runID>` (mkdir), ensure
  the parent `netjail` cgroup exists and has needed controllers.
- `Group.AddPID(pid int) error` — write pid to `cgroup.procs`.
- `Group.Path() string` — the absolute path (Task 6 needs it for the `socket cgroupv2`
  match; note the match uses the path relative to the cgroup mount — expose both if
  useful).
- `Group.WaitEmpty(ctx) <-chan struct{}` — watch `cgroup.events` (`populated 0`) via
  inotify/poll; signal when the last process exits. This drives FR-015 cleanup.
- `Group.Remove() error` — rmdir the cgroup (only works once empty); idempotent.

**Tests:** unit-test path construction and the `cgroup.events` parser (feed it sample
file contents). Root-gated integration: create → add self (a forked `sleep`) → observe
populated → kill → `WaitEmpty` fires → Remove succeeds. Skip when not root.

**Done when:** path/events parsing unit-tested; root-gated lifecycle test passes; Remove
idempotent; clear error on cgroup v1 hosts.

---

## 10. Task 8 — `internal/registry`  ⟨WAVE 1, parallel⟩

**Context:** The daemon must remember every run it started so `netjail ps` (FR-004, US-5)
can list them and so nothing leaks. You own an in-memory registry with a small
file-backed snapshot (so `ps` survives across CLI invocations while the daemon lives). No
root needed; this is data-structure + concurrency work.

**Depends on:** `api.TrackedProc`. **Used by:** Task 11.

**Build:**
- `New(statePath string) (*Registry, error)` — load prior snapshot if present.
- `Add(TrackedProc)`, `Remove(runID string)`, `List() []api.TrackedProc` — mutex-guarded.
- Persist a JSON snapshot on each mutation (atomic write: temp file + rename).
- `Reconcile()` — on daemon start, drop entries whose PID no longer exists (crash
  recovery), returning the stale RunIDs so the daemon can also tear down their firewall
  state.

**Tests (`-race`):** concurrent Add/Remove/List; snapshot persists and reloads; Reconcile
drops dead PIDs (use a definitely-dead pid). No root.

**Done when:** `go test -race ./internal/registry/...` green; snapshot round-trips;
Reconcile correct.

---

## 11. Task 9 — `internal/dnsproxy`  ⟨WAVE 2, parallel with Task 10⟩

**Context:** This is the heart of "domains become IPs." You run a DNS server that the
firewall redirects the cgroup's queries to. For each query: forward to the real upstream
resolver, log it (`api.DNSEvent`), and — if the queried name matches the run's `Matcher` —
add every resolved A-record IP to that run's allow-set (`api.AllowSet`) with the record's
TTL. You also maintain the per-run IP→domain map used to label connection logs (FR-012a
primary source).

**Depends on:** `api` (`Matcher`, `AllowSet`, `EventSink`), and needs Tasks 2/4/6's
*interfaces* only (already in `api`) — so you can build and test against mocks without
waiting for their internals. **Used by:** Task 11.

**Decision:** use `github.com/miekg/dns` (the de-facto Go DNS library) — pin + justify.

**Build:**
- `New(upstream string, sink api.EventSink) *Proxy` and `Proxy.ListenUDP/TCP(addr)`.
- Per run, register `(runID, matcher api.Matcher, allow api.AllowSet)` so a single proxy
  can serve multiple concurrent runs (it identifies the run by which cgroup's traffic was
  redirected — for MVP, the simplest robust approach is one proxy listener per run on a
  distinct port, chosen by the daemon and passed to Task 6's `dnsProxyAddr`; document this).
- On query: forward to upstream, capture answers, emit `DNSEvent`; for each A record whose
  owner name `matcher.Matches`, call `allow.Add(runID, ip, ttl)`; update the run's
  IP→domain map; return the response to the client unchanged.
- Expose `LookupDomain(runID, ip string) string` so the connection logger can label an IP
  with the domain that produced it.
- Handle upstream failure gracefully (log `DNSEvent.Err`, return SERVFAIL).

**Tests:** spin the proxy on `127.0.0.1:0`, point a `miekg/dns` client at it with a stub
upstream; assert: DNS event emitted, allow-set `Add` called only for matched names with
correct TTL, IP→domain map populated, unmatched names NOT added. Use mock `AllowSet`/
`Matcher`/`EventSink`. No root.

**Done when:** `go test -race ./internal/dnsproxy/...` green; matched-vs-unmatched
add behavior proven with mocks; upstream failure handled.

---

## 12. Task 10 — CLI: `internal/runner` + `cmd/netjail`  ⟨WAVE 2, parallel with Task 9⟩

**Context:** You build the program the user types. It parses subcommands, does the daemon
preflight, sends the setup request, and — critically — does the `exec` that turns the CLI
process into the target (FR-001a). You must NOT fork+wait (that would leave a wrapper). You
own the terminal indicator (FR-014) and exit-code behavior (FR-018, which is automatic once
you exec).

**Depends on:** `api`, `internal/ipc` (client), `internal/policy` (parse/validate). Does
NOT need the daemon internals.

**Build (`cmd/netjail` = thin arg dispatch; logic in `internal/runner`):**
- `netjail run [--allow x]... [--policy f] [--log path] -- <cmd> [args...]`:
  1. Parse flags + everything after `--` is the target argv (reject empty).
  2. Build the policy via `policy.Merge(policy.Parse(flags), policy.LoadFile(...))`.
  3. `ipc.Ping()` — if daemon unreachable, print the actionable error (start service / join
     group) and exit non-zero. **Never proceed.** (FR-003, SC-009.)
  4. `ipc.Setup(SetupRequest{Policy, Binary: argv[0], Mode: ModeEnforce})`. If
     `resp.Err != ""`, print it, exit non-zero, do NOT exec.
  5. Set the terminal-title indicator (OSC escape) — best-effort, restore on exit
     (register a `defer`/signal handler that runs *before* exec... note: after `exec`
     there are no defers, so set the title right before exec and rely on the shell/target
     to manage thereafter; document the limitation).
  6. `syscall.Exec(resolvedPath, argv, os.Environ())` — resolve argv[0] via `exec.LookPath`.
     On success this never returns; on failure, print and exit non-zero.
- `netjail observe -- <cmd>`: same as run but `Mode: ModeObserve` and (per FR-010) after
  the target exits, the *daemon* has the data; for MVP the CLI prints distinct
  destinations by tailing the run's JSONL log. (Simplest: observe execs like run; the
  distinct-destination summary is produced by reading the log file the daemon wrote. If
  cleaner to have the daemon return a summary, flag it — but exec means the CLI is gone, so
  the summary must be read from the log by a short `netjail observe` that does NOT exec but
  instead launches+waits? — DECISION NEEDED, see note.)
  > **Lead decision (RESOLVED):** `observe` uses fork+wait so it CAN print the summary
  > after the target exits; `run` uses exec. Observe is a diagnostic — naturalness matters
  > less than being able to report. Build observe as fork+wait; the daemon setup/teardown
  > is identical, only the CLI's launch differs.
- `netjail validate <path>`: `policy.LoadFile` + `policy.Validate`; exit 0/nonzero with
  message (SC-012). No daemon needed.
- `netjail ps`: `ipc.PS()`, print a table (SC-010). Empty list prints headers, not an
  error.

**Tests:** flag parsing (argv after `--`, missing `--`, empty target); `validate` exit
codes; `ps` table formatting with 0/1/N rows using a mock ipc client. The exec path is
verified end-to-end in Task 12 (can't unit-test exec-replaces-process easily) — but factor
it so the "resolve + argv build" is unit-tested separately from the `syscall.Exec` call.

**Done when:** unit tests green; `netjail validate` works standalone; `run`/`observe`
build the right request and preflight correctly (mock ipc); the observe question is
resolved with the lead before finalizing.

---

## 13. Task 11 — daemon wiring: `internal/daemon` + `cmd/netjaild` + packaging  ⟨WAVE 3, solo⟩

**Context:** You assemble the machine. You wire the ipc server (Task 5) to a handler that,
on `SetupRequest`, orchestrates: registry.Add → cgroup.Create → cgroup.AddPID(peer PID) →
firewall.Setup(cgroup path, dns proxy addr) → start/attach dnsproxy for the run → reply
`ready`; and starts a `cgroup.WaitEmpty` goroutine that on exit does firewall.Teardown +
cgroup.Remove + registry.Remove. You also handle preflight (root/caps), reconcile on
startup, and ship the systemd unit.

**Depends on:** Tasks 5,6,7,8,9 (their real implementations). **This is the integration
task** — expect to find seam gaps; flag them to the lead rather than hacking around a
package boundary.

**Build:**
- `cmd/netjaild/main.go`: preflight `os.Geteuid()==0` + required caps + cgroup v2 present +
  `nft` available (FR-016) → actionable errors. Create the `netjail` group check. Start the
  DNS proxy, ipc server; install signal handlers for graceful shutdown (tear down all runs).
- `internal/daemon`: the `SetupRequest` handler using peer PID from `ipc.PeerCred` (NOT a
  PID from the request body — trust the kernel, FR-002). Ordering matters: rules must be
  active BEFORE replying ready (FR-001a — no unprotected window). If any step fails,
  unwind everything already created and reply `Err`.
- `Reconcile()` on startup (Task 8) → tear down orphaned firewall/cgroup state from a prior
  crash.
- `packaging/netjaild.service`: systemd unit (`After=network.target`, root, restart on
  failure), plus a short `packaging/INSTALL.md`: create `netjail` group, install binaries,
  `systemctl enable --now netjaild` (FR-003 assumption).

**Tests:** root-gated integration: start daemon in-process, connect a test client, send a
Setup for a forked child PID, assert firewall rules exist + cgroup populated + registry
lists it; kill child → assert teardown within ~1s (SC-007) + registry empty. Skip when not
root.

**Done when:** root-gated integration proves setup→enforce→teardown lifecycle; failure
mid-setup unwinds cleanly; reconcile clears orphans; systemd unit + INSTALL.md present.

---

## 14. Task 12 — end-to-end verification + SNI eBPF spike-gate + docs  ⟨WAVE 4, solo⟩

**Context:** Prove the whole thing against the spec's success criteria on a real (root)
Linux host, resolve the SNI layer, and write the honest user docs.

**Build / do:**
- **E2E harness** (root-gated, `//go:build linux` + skip if not root): drive real
  `netjail`/`netjaild` binaries and assert each SC:
  - SC-001 allow/block with a real domain (use a controllable target like `curl`).
  - SC-002 `pgrep` shows target as child of the harness shell, no `netjail` between.
  - SC-003 Ctrl-C reaches target; state gone <1s.
  - SC-004 literal-IP allow with zero DNS.
  - SC-005 JSONL has all 5 fields. SC-006 BLOCK line on terminal.
  - SC-007 nothing leaks post-exit. SC-008 uid/env preserved. SC-009 daemon-down refusal.
  - SC-011 observe prints destinations, nothing leaks. SC-012 validate. SC-013 bystander
    process unaffected.
- **SNI eBPF spike-gate (FR-012b):** time-box (~1 day). Attach an eBPF program
  (`github.com/cilium/ebpf`, CO-RE) to capture the ClientHello for the run's cgroup and
  feed bytes to `internal/sniff`. If it works robustly on kernel 6.8 → wire it into the
  connection log (SNI/ALPN populated, SC-010). If it proves fragile/over-budget → STOP,
  fall back to DNS-correlated hostnames only, mark SC-010's SNI portion as MVP-2, and
  record the decision. Either outcome is acceptable per FR-012b — do not blow the budget
  chasing it.
- **Docs honesty (constitution + spec assumption):** `README.md` + `--help` text MUST
  state plainly: IP-only enforcement; a domain sharing a CDN IP with an allowed domain may
  be reachable; DoH/hardcoded-resolver traffic bypasses the domain→IP mapping and fails
  closed (allowed domains reached that way will be blocked). Diagnosis tip: a BLOCK with no
  matching DNS log ⇒ the app resolved out-of-band.
- Run `verify-done` end-to-end and capture evidence in the PR.

**Done when:** all applicable SCs demonstrated on a root host with captured output; SNI
spike resolved one way or the other and documented; README/`--help` state the limitations
honestly; `go test ./...` green unprivileged (integration skipped) and green under root.

---

## 15. Readiness gate (lead self-check before dispatch)

- Every FR mapped to a task? FR-001a/b/c→T10/11/7; FR-002/003→T5/10/11; FR-004→T8/11;
  FR-005/006/007/008→T6/7/9/11; FR-009→T2; FR-010→T10/6; FR-011→T4/9; FR-012/012a/012b→
  T4/3/9/12; FR-013→T4; FR-014→T10; FR-015→T7/11; FR-016→T11; FR-017/018→T10 (via exec). ✅
- Every SC has a home in T12's harness? ✅ (SC-001..013 enumerated there.)
- New dependencies justified? `yaml.v3` (T2), `google/nftables` (T6), `miekg/dns` (T9),
  `cilium/ebpf` (T12, spike), `x/sys/unix` (T5/7). Each needs a one-line PR justification;
  all are standard, well-maintained, pinnable. ✅
- Placeholders? None — every task has concrete signatures + tests + done-criteria.
- Open decision before build: **RESOLVED by lead** — `observe` forks+waits (so it can
  print the destination summary after exit); `run` execs. Task 10 builds accordingly.

**Verdict: PASS** — dispatch-ready.
```
