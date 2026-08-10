# netjail / netjail netns backend
#
# `make build` needs no root. `make install` needs root, and is the only step that
# grants a capability to a binary.

GO      ?= go
PREFIX  ?= /usr
LIBEXEC := $(PREFIX)/libexec/netjail
BINDIR  := $(PREFIX)/bin
ETCDIR  := /etc/netjail
UNITDIR := /etc/systemd/system

# The netns backend is stdlib-only, so it builds without network access to fetch
# modules. NEW_PKGS is what `make check` exercises.
NEW_PKGS := ./internal/netconf/... ./internal/nsfirewall/... ./internal/netns/... \
            ./internal/nssetup/... ./internal/check/... ./internal/shellenv/... \
            ./internal/ui/... ./internal/cspolicy/... ./internal/policystore/... \
            ./internal/events/... ./internal/csca/... ./internal/csproxy/... \
            ./internal/csdns/... ./cmd/netjaild/... \
            ./cmd/netjail/... ./cmd/netjail-enter/... ./cmd/netsetup/...

.PHONY: build check test vet fmt install install-check uninstall clean

build:
	$(GO) build -o bin/netjail        ./cmd/netjail
	$(GO) build -o bin/netjaild       ./cmd/netjaild
	$(GO) build -o bin/netsetup  ./cmd/netsetup
	# netjail-enter is static so that carrying a file capability never involves the
	# dynamic loader, and it depends on nothing outside the standard library.
	CGO_ENABLED=0 $(GO) build -ldflags '-s -w' -o bin/netjail-enter ./cmd/netjail-enter

check: fmt vet test

# Scoped to the netns backend on purpose: a repo-wide gofmt would reformat the
# cgroup-backend files and tangle unrelated changes into this work.
fmt:
	gofmt -l -w $(shell git ls-files 'internal/netconf/*.go' 'internal/nsfirewall/*.go' 'internal/netns/*.go' 'internal/nssetup/*.go' 'internal/check/*.go' 'internal/shellenv/*.go' 'internal/ui/*.go' 'internal/cspolicy/*.go' 'internal/policystore/*.go' 'internal/events/*.go' 'internal/csca/*.go' 'internal/csproxy/*.go' 'internal/csdns/*.go' 'cmd/netjaild/*.go' 'cmd/netjail/*.go' 'cmd/netjail-enter/*.go' 'cmd/netsetup/*.go')

vet:
	$(GO) vet $(NEW_PKGS)

test:
	$(GO) test $(NEW_PKGS)

# install deliberately does NOT depend on build.
#
# Building under sudo would write root-owned files into the invoking user's Go
# build cache and leave root-owned binaries in bin/, and it needs the Go
# toolchain on root's PATH, which sudo's secure_path usually strips. Build as
# yourself, install as root:
#
#     make build
#     sudo make install
#
install: install-check
	install -d $(LIBEXEC) $(BINDIR) $(ETCDIR) $(UNITDIR)
	install -m 0755 bin/netsetup $(LIBEXEC)/netsetup
	install -m 0755 bin/netjail       $(BINDIR)/cs
	install -m 0755 bin/netjaild      $(BINDIR)/csd
	ln -sf cs $(BINDIR)/netjail
	# netjail-enter is the one privileged binary. cap_sys_admin+ep lets it call setns
	# without ever being root and without the setuid bit; it drops the capability
	# before touching argv. Mode 0755 is fine: the capability, not the mode, is
	# what grants privilege, and the binary takes no input that changes what it does.
	install -m 0755 bin/netjail-enter $(LIBEXEC)/netjail-enter
	setcap cap_sys_admin+ep $(LIBEXEC)/netjail-enter
	# Never clobber an operator-edited config.
	[ -f $(ETCDIR)/net.conf ] || install -m 0644 packaging/etc/net.conf $(ETCDIR)/net.conf
	install -m 0644 packaging/systemd/netjail-net.service $(UNITDIR)/
	systemctl daemon-reload
	@echo
	@echo "installed. next:"
	@echo "  sudo systemctl enable --now netjail-net"
	@echo "  netjail install"
	@echo "  netjail check"
	@echo
	@echo "netjail install writes a default policy, generates the CA and starts the proxy."

# Fail early and legibly if the binaries are missing, rather than part-way
# through installing with a confusing `install: cannot stat` error.
install-check:
	@for b in cs csd netsetup netjail-enter; do \
		if [ ! -x bin/$$b ]; then \
			echo "error: bin/$$b is missing." >&2; \
			echo "       Run 'make build' as your normal user first, then 'sudo make install'." >&2; \
			exit 1; \
		fi; \
	done
	@if [ -O bin/netjail-enter ] && [ "$$(id -u)" = "0" ] && [ "$$(stat -c %u bin/netjail-enter)" = "0" ]; then \
		echo "warning: bin/ is root-owned; it was probably built with sudo." >&2; \
		echo "         'make clean && make build' as your normal user is cleaner." >&2; \
	fi

uninstall:
	-systemctl disable --now netjail-net
	rm -f $(UNITDIR)/netjail-net.service
	rm -f $(BINDIR)/cs $(BINDIR)/netjail
	rm -rf $(LIBEXEC)
	systemctl daemon-reload
	@echo "removed. $(ETCDIR) left in place; delete it by hand if you want it gone."

clean:
	rm -rf bin
