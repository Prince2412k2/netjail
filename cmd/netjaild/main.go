// Command netjaild is the root NetJail daemon: it preflight-checks the host, loads the
// process registry, reconciles state left over from a prior crash, starts the shared
// NFLOG connection logger, and serves the unix-socket IPC API until told to stop.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/gateway/netjail/internal/daemon"
	"github.com/gateway/netjail/internal/ipc"
	"github.com/gateway/netjail/internal/registry"
)

// socketPath is where netjaild listens (FR-002), matching the CLI's default
// (internal/runner.DefaultSocketPath).
const socketPath = "/run/netjail/netjaild.sock"

const registryStatePath = "/run/netjail/registry.json"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	mount, err := daemon.Preflight()
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(registryStatePath), 0o755); err != nil {
		return fmt.Errorf("netjaild: creating state directory: %w", err)
	}
	reg, err := registry.New(registryStatePath)
	if err != nil {
		return fmt.Errorf("netjaild: loading registry: %w", err)
	}

	d := daemon.New(mount, reg, daemon.DefaultUpstreamDNS, daemon.DefaultNFLOGGroup)
	d.Reconcile()

	closeLogger, err := d.StartConnLogger()
	if err != nil {
		return fmt.Errorf("netjaild: starting connection logger: %w", err)
	}
	defer closeLogger()

	srv, err := ipc.Listen(socketPath)
	if err != nil {
		return fmt.Errorf("netjaild: listening on %s: %w", socketPath, err)
	}
	defer srv.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ctx, d.Handler()) }()

	var runErr error
	select {
	case <-ctx.Done():
		// SIGINT/SIGTERM: cancel, wait for Serve to notice the closed listener.
		if err := <-serveErr; err != nil {
			runErr = fmt.Errorf("netjaild: serve: %w", err)
		}
	case err := <-serveErr:
		// Serve stopped on its own (e.g. socket error) before any signal.
		if err != nil {
			runErr = fmt.Errorf("netjaild: serve: %w", err)
		}
	}

	d.Shutdown()
	return runErr
}
