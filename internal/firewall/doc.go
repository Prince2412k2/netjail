// Package firewall programs the per-run nftables ruleset that enforces netjail's
// egress policy: default-deny for the run's cgroup, DNS redirect to the daemon's
// proxy, and an allow-set of IPv4 addresses that the DNS proxy grows as domains
// resolve. It implements api.AllowSet.
//
// Approach: render an `nft -f` ruleset as text and apply it by shelling out to the
// `nft` binary, rather than using github.com/google/nftables' netlink API directly.
//
// Why: the enforcement hinges on nft's `socket cgroupv2 level N "<path>"` matcher,
// which restricts a rule to sockets owned by processes in a given cgroup. The
// google/nftables Go library exposes the underlying expr.Socket structure (key
// SocketKeyCgroupv2 + a numeric Level), but the *translation* from a cgroup path
// string to the value the kernel actually compares against is normally done by the
// nft(8) command-line frontend at ruleset-load time, and that translation isn't
// exposed as a reusable Go API in the library. Reimplementing it independently risks
// subtly diverging from what `nft` does and from what was verified on the target
// kernel. Shelling out to `nft -f` reuses the exact, already-verified ruleset shape
// (see the MVP-1 plan's Task 6 section and the kernel 6.8 / nft 1.0.9 smoke test)
// byte-for-byte, so the enforcement path is exactly what was proven to work.
//
// Rule construction (RenderOnly) has no side effects and needs no privilege, so it
// is unit-tested directly. Setup/Add/Teardown require root (CAP_NET_ADMIN) and a
// working `nft` binary; those are exercised only by root-gated integration tests.
package firewall
