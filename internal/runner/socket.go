package runner

import "os"

// DefaultSocketPath is where netjaild listens (FR-002).
const DefaultSocketPath = "/run/netjail/netjaild.sock"

// socketEnvVar overrides DefaultSocketPath, for tests and non-standard installs.
const socketEnvVar = "NETJAIL_SOCKET"

// SocketPath returns the netjaild socket path: NETJAIL_SOCKET if set, else DefaultSocketPath.
func SocketPath() string {
	if v := os.Getenv(socketEnvVar); v != "" {
		return v
	}
	return DefaultSocketPath
}
