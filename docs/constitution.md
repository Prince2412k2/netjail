# NetJail — Constitution

Standing principles for this project. Every spec, plan, and review is checked against
these. Changing this file is a team decision, not an edit.

## Product principles

1. NetJail is for developers and operators who want to run an untrusted or noisy process
   (e.g. `some-cli`, a build tool, an agent) with **outbound network control and full
   visibility** — approve destinations, block the rest, see every DNS lookup and
   connection attempt. The one job it must do well: default-deny egress by domain, with
   an honest audit log.
2. NetJail deliberately does NOT do: filesystem isolation, user isolation, process/syscall
   sandboxing, container replacement, inbound filtering, or HTTPS MITM/payload inspection.
   It is network egress control and nothing more.

## Engineering principles

1. **Simplicity gate:** new dependencies, services, or abstractions need a written
   justification in the plan. Default answer is no. Prefer the standard library and a
   single well-maintained netlink library over sprawling deps.
2. **Tests:** every feature lands with tests for its acceptance criteria; bug fixes land
   with a regression test. Policy matching (exact + wildcard) and log formatting must have
   pure unit tests; namespace/firewall wiring is covered by root-gated integration tests
   that are skipped when not privileged.
3. **Compatibility:** the CLI surface (`run`, `observe`, `validate`) and the JSON log
   schema in the PRD are the stable contract; changes to either are breaking and need
   explicit sign-off.
4. **Safety & cleanup:** privileged operations must preflight-check capabilities and fail
   with actionable errors. Every created network resource is registered for teardown and
   removed on normal exit, signal, and panic — no leaked namespaces, veths, or NAT rules.
   Default is deny: a misconfiguration must fail closed (block), never fail open (allow).

## Review gates

- Specs must have testable acceptance criteria and an out-of-scope section.
- Plans must pass the readiness gate (PASS/CONCERNS/FAIL) before implementation.
- No merge without verify-done evidence in the PR.
