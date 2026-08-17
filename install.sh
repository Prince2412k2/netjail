#!/usr/bin/env bash
# netjail installer.
#
# Linux: builds as you, installs the privileged pieces with one sudo prompt,
# brings the namespace up, and writes a starter policy.
#
# macOS (or anything else): explains why there is nothing to install rather
# than pretending to work. Network namespaces, veth pairs and nftables are
# Linux kernel primitives with no macOS equivalent, and the only way to get
# an equivalent on macOS is a Linux VM — which would mean sharing your files
# into that VM instead of them genuinely being your host filesystem, the
# exact tradeoff this tool exists to avoid. See MANUAL.md's "Platform
# support" section.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$repo_root"

log()  { printf '%s\n' "$*"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
step() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }

need() {
    command -v "$1" >/dev/null 2>&1 || die "missing required tool: $1"
}

macos_message() {
    cat <<'EOF'
netjail cannot be installed on macOS.

This is not a missing feature — the containment design depends on Linux
kernel primitives (network namespaces, veth pairs, nftables) that macOS has
no equivalent for. Emulating them would require a Linux virtual machine, and
the moment your command runs inside a VM instead of directly on this
machine, you're back to sharing files into it rather than the command
genuinely seeing your real filesystem — which is precisely the container/VM
overhead netjail was built to avoid.

If you have a Linux machine or VM available, run this script there instead.
See MANUAL.md's "Platform support" section for the full reasoning.
EOF
}

unsupported_message() {
    cat <<EOF
netjail does not support this platform ($(uname -s)).

It requires Linux network namespaces, veth pairs and nftables. See
MANUAL.md's "Platform support" section.
EOF
}

install_linux() {
    need go
    need nft
    need ip
    need systemctl
    need setcap

    step "Building (as $(whoami), no root needed)"
    make build

    step "Installing binaries and the netjail-enter capability (needs sudo once)"
    sudo make install

    step "Bringing the namespace up"
    sudo systemctl enable --now netjail-net

    step "Writing a starter policy, generating the CA, starting the proxy"
    ./bin/netjail install

    step "Verifying containment"
    if ./bin/netjail check; then
        log
        log "netjail is installed and verified. Try:"
        log
        log "    netjail run curl -sS https://example.com/    # blocked by default"
        log "    netjail policy allow example.com:443"
        log "    netjail run curl -sS https://example.com/    # now allowed"
        log "    netjail logs                                 # watch it live"
        log
        log "Full docs: MANUAL.md"
    else
        log
        die "install finished but 'netjail check' reported a problem — see the output above."
    fi
}

main() {
    case "$(uname -s)" in
        Linux)
            install_linux
            ;;
        Darwin)
            macos_message
            exit 1
            ;;
        *)
            unsupported_message
            exit 1
            ;;
    esac
}

main "$@"
