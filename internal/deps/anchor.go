// Package deps anchors module dependencies that parallel task packages will import,
// so `go mod tidy` does not prune them before those packages exist. DELETE this file
// once policy/ipc/firewall/cgroup/dnsproxy import these directly (end of wave 2).
package deps

import (
	_ "github.com/google/nftables"
	_ "github.com/miekg/dns"
	_ "golang.org/x/sys/unix"
	_ "gopkg.in/yaml.v3"
)
