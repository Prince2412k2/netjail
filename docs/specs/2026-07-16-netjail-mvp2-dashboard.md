# NetJail MVP-2 (Profiles & Dashboard) — Spec

_Date: 2026-07-16. Builds on **MVP-1** (`2026-07-16-netjail-mvp1-core.md`), which must be
shipped and verified first. MVP-2 adds saved profiles and a local dashboard for creating
profiles and viewing traffic. Depends on MVP-1's daemon, registry, DNS proxy, and
connection logger already being correct._

## Context & confirmed decisions

- **Depends on MVP-1.** No MVP-2 work starts until MVP-1's SC-001..012 pass end-to-end;
  the exec-into-netns handoff and cleanup must be proven before UI sits on top of them.
- **Profiles** are named, saved allowlists (`~/.config/netjail/profiles/<name>.yaml`),
  the reusable unit `netjail run --profile <name>` and the dashboard operate on. Same
  schema as an MVP-1 `--policy` file (`allow:` IPs/domains/wildcards + `logging:`).
- **Dashboard** is served by `netjaild`, **bound to loopback only**, and **authenticates
  with the sudo password** (see FR-206) — no anonymous access. It is a management +
  observability surface: create/edit/delete profiles and view live/historical traffic.
- **`watch`** is the terminal-interactive counterpart to the dashboard's profile builder:
  run a binary blocked-and-logged, watch attempted destinations live in a TUI, select a
  subset, and save them as a profile — without leaving the terminal.

## User stories

### US-201 — Saved profiles (P1)
As an operator, I manage named profiles instead of repeating `--allow` flags.
- **Independent test:** `netjail profile create work --allow api.anthropic.com --allow
  github.com`, then `netjail profile list` shows `work`, then `netjail run --profile work
  -- some-cli` enforces exactly those (via the MVP-1 enforcement path).

### US-202 — Build a profile by watching (P1)
As an operator, I discover a binary's destinations interactively and save the ones I want.
- **Independent test:** `netjail watch -- <bin>` opens a TUI listing distinct attempted
  destinations live (all blocked, nothing leaves); I select a subset, name it, and a
  profile file is written and immediately usable by `netjail run --profile <name>`.

### US-203 — Dashboard: manage profiles (P2)
As an operator, I create/edit/delete profiles from a local web UI.
- **Independent test:** after authenticating, the dashboard lists the same profiles as
  `netjail profile list`; creating/deleting one there is reflected in the CLI and on disk.

### US-204 — Dashboard: view traffic (P2)
As an operator, I watch traffic for currently-tracked processes and browse history.
- **Independent test:** with a `netjail run` active, the dashboard shows that process
  (matching `netjail ps`) and streams its ALLOW/BLOCK/DNS log entries live; past runs'
  logs are browsable.

## Functional requirements

### Profiles
- **FR-201:** The system MUST store named profiles at
  `~/.config/netjail/profiles/<name>.yaml`, schema-identical to MVP-1 policy files.
- **FR-202:** `netjail profile create|list|show|delete|validate <name>` MUST manage
  profile files (create from `--allow` flags or from a `watch` selection; list; show
  resolved contents; delete; validate via MVP-1's shared validation routine).
- **FR-203:** `netjail run --profile <name>` MUST load the profile and enforce it through
  the unchanged MVP-1 enforcement path; `--profile`, `--policy`, and `--allow` MUST merge
  as a union when combined.

### Watch TUI
- **FR-204:** `netjail watch -- <cmd>` MUST run the target with an empty allow-set
  (block all) + full logging (reusing MVP-1's observe enforcement), and present a live
  TUI listing distinct attempted destinations (IP + domain/SNI) as they occur, updating
  within ~1s of each attempt.
- **FR-205:** From the `watch` TUI, the user MUST be able to select a subset of observed
  destinations, name them, and save a new or existing profile, without restarting the
  target.

### Dashboard
- **FR-206:** `netjaild` MUST serve an HTTP dashboard **bound to loopback only**, gated by
  **sudo-password authentication** (the user proves local admin rights; a failed/absent
  auth yields no access to profiles or logs). No unauthenticated endpoints beyond a
  static login page. Session tokens MUST be short-lived and bound to loopback.
- **FR-207:** The dashboard MUST list, create, edit, and delete profiles, with changes
  written to the same files the CLI uses (single source of truth; no divergent store).
- **FR-208:** The dashboard MUST show currently-tracked processes (from MVP-1's FR-004
  registry, matching `netjail ps`) and stream each one's live connection log
  (ALLOW/BLOCK/DNS with SNI detail), plus browse completed runs' logs.
- **FR-209:** The dashboard MUST clearly state it is a local admin tool not intended for
  exposure beyond loopback, and MUST refuse to bind to a non-loopback address.

## Success criteria

- **SC-201:** A profile created via `netjail profile create` enforces exactly its entries
  under `netjail run --profile`, verified against the MVP-1 allow/block behavior. (FR-201..203)
- **SC-202:** `netjail watch -- <bin>` shows attempted destinations live, and a saved
  selection produces a profile usable by a later `run --profile`; zero payload leaves the
  host during watch. (FR-204, FR-205)
- **SC-203:** Profiles created/deleted in the dashboard appear/disappear in
  `netjail profile list` and on disk, and vice versa. (FR-207)
- **SC-204:** With a run active, the dashboard shows it (matching `netjail ps`) and
  streams its log entries live. (FR-208)
- **SC-205:** The dashboard rejects access without valid sudo-password auth, and refuses
  to bind to any non-loopback address. (FR-206, FR-209)

## Out of scope (MVP-2)

- Everything already out of scope in MVP-1 (IPv6, fs/user isolation, SNI blocking,
  iptables, cross-host, etc.).
- Remote/multi-user dashboard access, RBAC, TLS termination for the dashboard (loopback +
  sudo-auth only).
- Live-editing a running process's active policy (still requires a restart; profiles are
  applied at run start).
- Dashboard-initiated process launching (the dashboard observes/manages; launching stays
  in the CLI for MVP-2).

## Assumptions

- MVP-1 is merged and its SCs pass; MVP-2 reuses its daemon, registry, DNS proxy, logger,
  validation, and enforcement paths unchanged.
- Sudo-password auth is verified by the daemon (which already runs as root) against the
  local system, without storing the password.
- The dashboard frontend is a self-contained local asset bundle served by the daemon; no
  external CDN/network dependency at runtime.

## Open clarifications

None outstanding — revisit dashboard auth mechanics (PAM vs `sudo -v`) at plan time.
