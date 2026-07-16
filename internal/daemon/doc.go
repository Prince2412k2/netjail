// Package daemon assembles the daemon-side subsystems (registry, cgroup, firewall,
// dnsproxy, logevent) into the SetupRequest/PS handler that internal/ipc's Server
// dispatches to, plus the NFLOG-based connection logger. This is the integration
// layer: it holds no protocol/business logic of its own beyond ordering and
// unwind-on-failure, all of which lives in the packages it wires together.
package daemon
