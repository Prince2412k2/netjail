// Package deps anchors module dependencies that a not-yet-built package will import,
// so `go mod tidy` does not prune them early. DELETE this file once internal/dnsproxy
// imports miekg/dns directly (wave 2).
package deps

import _ "github.com/miekg/dns"
