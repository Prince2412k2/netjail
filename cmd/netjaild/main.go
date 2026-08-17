// Command csd is the filtering proxy: the sandbox's only route to the Internet.
//
// It runs as the invoking user with no capabilities. Every port it binds is above
// 1024 precisely so that this is possible — the namespace redirects 53, 80 and 443
// to them, so nothing here needs privilege.
//
// Startup order matters. The policy is loaded before any listener is opened, so
// there is no window in which the proxy accepts a connection without knowing what
// it is allowed to do. A policy that fails to load is not fatal: the proxy starts
// with an empty store, which denies everything and says why on every request. That
// is a better failure than not starting at all, because a proxy that is absent
// gives the namespace no listener and a far more confusing error.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/gateway/netjail/internal/csca"
	"github.com/gateway/netjail/internal/csdns"
	"github.com/gateway/netjail/internal/cspolicy"
	"github.com/gateway/netjail/internal/csproxy"
	"github.com/gateway/netjail/internal/events"
	"github.com/gateway/netjail/internal/netconf"
	"github.com/gateway/netjail/internal/policystore"
	"github.com/gateway/netjail/internal/shellenv"
	"github.com/gateway/netjail/internal/userdirs"
)

func main() {
	var configDir string
	flag.StringVar(&configDir, "config", defaultConfigDir(), "directory holding policy.json and ca/")
	flag.Parse()

	log.SetFlags(0)
	log.SetPrefix("csd: ")

	if err := run(configDir); err != nil {
		log.Fatal(err)
	}
}

func defaultConfigDir() string {
	dir, err := userdirs.ConfigDir()
	if err != nil {
		return "."
	}
	return dir
}

func run(configDir string) error {
	cfg, err := netconf.Load(netconf.DefaultPath)
	if err != nil {
		return err
	}

	runtimeDir, err := shellenv.RuntimeDir()
	if err != nil {
		return err
	}

	sink, err := events.NewSink(runtimeDir)
	if err != nil {
		return err
	}
	defer sink.Close()

	// The CA is optional at startup but its absence is loud: without it TLS cannot
	// be intercepted, so path rules cannot be enforced and every https connection
	// is refused rather than silently tunnelled.
	var ca *csca.CA
	caDir := filepath.Join(configDir, "ca")
	if ca, err = csca.Load(caDir); err != nil {
		log.Printf("no usable CA in %s (%v)", caDir, err)
		log.Printf("https connections will be REFUSED until you run: netjail setup-ca")
		ca = nil
	}

	// Policy before listeners.
	store := &policystore.Store{}
	policyPath := filepath.Join(configDir, "policy.json")
	watcher := policystore.NewWatcher(store, policyPath)
	watcher.OnReload = func(p *cspolicy.Policy) {
		hosts, paths, version := p.Summary()
		log.Printf("policy loaded: version=%s hosts=%d path-rules=%d", version, hosts, paths)
	}
	watcher.OnError = func(err error) {
		// Visible, per the requirement that a reload failure is never silent. The
		// previous policy stays in force; if there was none, everything is denied.
		log.Printf("POLICY RELOAD FAILED, keeping previous policy: %v", err)
	}

	stop := make(chan struct{})
	var closeOnce bool
	shutdown := func() {
		if !closeOnce {
			closeOnce = true
			close(stop)
		}
	}

	proxy := &csproxy.Proxy{
		Store: store,
		CA:    ca,
		Sink:  sink,
		Logf:  func(format string, args ...any) { log.Printf(format, args...) },
	}

	httpLn, err := net.Listen("tcp", cfg.HostAddr(cfg.HTTPPort))
	if err != nil {
		return bindError(cfg, err)
	}
	defer httpLn.Close()

	tlsLn, err := net.Listen("tcp", cfg.HostAddr(cfg.HTTPSPort))
	if err != nil {
		return bindError(cfg, err)
	}
	defer tlsLn.Close()

	dnsPC, err := net.ListenPacket("udp", cfg.HostAddr(cfg.DNSPort))
	if err != nil {
		return bindError(cfg, err)
	}
	defer dnsPC.Close()

	errs := make(chan error, 5)

	go func() { errs <- watcher.Run(stop) }()
	go func() { errs <- sink.Serve(runtimeDir, stop) }()
	go func() { errs <- proxy.Serve(httpLn, proxy.HandleHTTP) }()
	go func() { errs <- proxy.Serve(tlsLn, proxy.HandleTLS) }()

	dns := &csdns.Server{
		Answer: cfg.HostIP,
		Logf:   func(format string, args ...any) { log.Printf("dns: "+format, args...) },
	}
	go func() { errs <- dns.Serve(dnsPC, stop) }()

	log.Printf("listening: http=%s tls=%s dns=%s", cfg.HostAddr(cfg.HTTPPort), cfg.HostAddr(cfg.HTTPSPort), cfg.HostAddr(cfg.DNSPort))
	log.Printf("events: %s", events.SocketPath(runtimeDir))

	signals := make(chan os.Signal, 4)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)

	for {
		select {
		case sig := <-signals:
			if sig == syscall.SIGHUP {
				log.Print("SIGHUP: reloading policy")
				watcher.ReloadNow()
				continue
			}
			log.Printf("%s: shutting down", sig)
			shutdown()
			// Closing the listeners is what stops the accept loops. The namespace
			// then has nothing listening, which means no connectivity — the correct
			// direction for a proxy that is going away.
			httpLn.Close()
			tlsLn.Close()
			dnsPC.Close()
			return nil

		case err := <-errs:
			if err == nil || errors.Is(err, net.ErrClosed) {
				continue
			}
			shutdown()
			return err
		}
	}
}

// bindError distinguishes the two ways binding fails, because they call for
// opposite responses and conflating them wastes an operator's time.
func bindError(cfg netconf.Config, err error) error {
	switch {
	case errors.Is(err, syscall.EADDRNOTAVAIL):
		// The address does not exist, so the veth has not been created.
		return fmt.Errorf("cannot bind %s: %w\n"+
			"    the sandbox veth does not exist; run: sudo systemctl start netjail-net",
			cfg.HostIP, err)

	case errors.Is(err, syscall.EADDRINUSE):
		// Something else holds the port. Most often a wildcard listener on
		// 0.0.0.0, which covers our specific address too.
		return fmt.Errorf("cannot bind %s: %w\n"+
			"    another process already holds this port, most likely a wildcard\n"+
			"    listener on 0.0.0.0. Find it with:  ss -ltnp | grep %d\n"+
			"    then either stop it, or move the proxy by setting http_port,\n"+
			"    https_port or dns_port in %s and re-running\n"+
			"    sudo systemctl restart netjail-net",
			cfg.HostIP, err, cfg.HTTPPort, netconf.DefaultPath)

	default:
		return fmt.Errorf("cannot bind %s: %w", cfg.HostIP, err)
	}
}
