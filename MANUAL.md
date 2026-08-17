# netjail — manual

netjail runs **any command** with its networking sandboxed and nothing else touched.
Same filesystem, same working directory, same user, same `$HOME`, same installed
binaries, same environment. The only thing that changes is what the process — and
every process it spawns — can reach on the network.

It is not built for one program. `netjail run <command>` works for a shell, a test
suite, `npm install`, a Python script you don't fully trust, a downloaded binary you
want to watch before trusting further, or an AI coding agent. The command is just an
argument.

```bash
netjail run pytest
netjail run npm install
netjail run python3 scrape.py
netjail run ./some-binary-someone-sent-you
netjail run some-cli
netjail shell               # an interactive sandboxed shell
```

Linux only — see [Platform support](#platform-support) for why.

---

## Contents

- [How it holds together](#how-it-holds-together)
- [Requirements](#requirements)
- [Install](#install)
- [Quick start](#quick-start)
- [Commands](#commands)
- [The policy file](#the-policy-file)
- [Reading the logs](#reading-the-logs)
- [Certificates and HTTPS filtering](#certificates-and-https-filtering)
- [Common workflows](#common-workflows)
- [Troubleshooting](#troubleshooting)
- [Uninstall](#uninstall)
- [Known limitations](#known-limitations)
- [Platform support](#platform-support)

---

## How it holds together

```
  your command + every child it spawns
        │
        ▼
  a persistent Linux network namespace
   nftables: default-drop, only the proxy reachable
        │ veth
        ▼
  the host                          ← NOT a router: no forwarding, no NAT
   independently guarantees the namespace has no other way out
        │
        ▼
  netjaild  (runs as you, no special privileges)
   decides host + path, terminates TLS to filter HTTPS paths
        │
        ▼
  the Internet
```

Two things make this different from running inside a container:

1. **No filesystem isolation.** There is no image, no mounts, no copied binaries.
   The sandboxed process sees the exact files an unsandboxed one would.
2. **Containment survives its own firewall being deleted.** The namespace's
   firewall is one of five independent layers; three of them live on the host,
   so `nft flush ruleset` inside the namespace does not restore Internet access.
   `docs/netjail-design.md` walks through why, layer by layer, with the actual
   test to prove it yourself.

## Requirements

- Linux with network namespace support (any distro shipping a kernel from the
  last decade has this)
- `nftables`, `iproute2` (`ip`), `systemd`
- Go 1.21+ to build (nothing else — the whole tool is stdlib-only, no
  third-party dependencies)

## Install

```bash
./install.sh
```

This builds the binaries, installs them, creates the namespace's system service,
and writes a starter policy. It asks for your password once, for the one step
that needs root (see [why](#why-does-it-need-root) below). Re-run it any time to
pick up an update — it never overwrites a policy file you've already edited.

Prefer to see each step, or run it non-interactively? Do it by hand:

```bash
make build                                    # as yourself — no root needed
sudo make install                             # binaries + one capability + system unit
sudo systemctl enable --now netjail-net       # bring the namespace up
netjail install                               # starter policy, CA, proxy service
netjail check                                 # verify containment end to end
```

### Why does it need root?

Exactly once, to create the network namespace, the veth pair, and the nftables
rules. That step lives in a single-purpose helper (`netjail-enter`, ~150 lines)
that carries one Linux capability (`CAP_SYS_ADMIN`) rather than running as root
outright, takes no runtime input, and drops the capability before it looks at
anything you passed it. Every day-to-day use of `netjail` after that — `run`,
`shell`, `logs`, `check` — runs as you, with no elevated privilege at all.

## Quick start

```bash
netjail run curl -sS https://example.com/     # blocked: example.com isn't allowlisted
netjail policy allow example.com:443          # add it
netjail run curl -sS https://example.com/     # now it works, no restart needed
netjail logs                                  # watch requests live, in another terminal
```

## Commands

```
netjail run <command> [args...]   run any command inside the sandbox
netjail shell                     start a sandboxed interactive shell
netjail some-cli [args...]          sugar for "netjail run some-cli"

netjail logs [--verbose|--json]   watch requests live
netjail status                    current state: namespace, proxy, policy, CA
netjail check [--full]            actively verify containment (add sudo for
                                   the checks that read the live nftables rules)

netjail policy show               print the policy file
netjail policy validate           check it compiles, list what it allows
netjail policy allow HOST:PORT    add an entry, validated before it's written
netjail setup-ca [--rotate]       (re)generate the local HTTPS-interception CA
netjail install                   write a starter policy, generate the CA,
                                   start the proxy service
```

`netjail run` and `netjail shell` accept two flags of their own, given *before*
the command:

```bash
netjail run --no-tint --no-title <command>
```

- `--no-tint` — don't tint the terminal background
- `--no-title` — don't set the terminal window title

(`netjail some-cli` passes every argument straight to an AI coding agent, so these two
flags aren't available there — use `netjail run --no-tint some-cli ...` instead.)

### What you'll notice while it's active

- The terminal background gets a faint red tint, and the window title is
  prefixed `[sandbox]`. Both survive full-screen terminal apps (they're
  terminal-level settings, not something printed to the screen) and both
  disappear automatically when a sandboxed shell exits.
- `netjail shell` prefixes your prompt with `[sandbox]` and otherwise runs your
  normal `~/.bashrc` / `~/.zshrc` — same aliases, same functions, same `$PATH`
  customizations.
- A sandboxed process can check `$NETJAIL` (set to `1`) to detect it's running
  contained, if a script needs to know.

## The policy file

`~/.config/netjail/policy.json` — created by `netjail install`, edited by hand
or with `netjail policy allow`.

```json
{
  "whitelist": [
    "api.anthropic.com:443",
    "registry.npmjs.org:443",
    "github.com:443",
    "*.githubusercontent.com:443"
  ],
  "blocked_paths": [
    { "host": "api.anthropic.com", "path_prefix": "/api/event_logging" }
  ],
  "no_intercept": []
}
```

**Semantics:**

- Every entry is `host:port` — the port is required, there's no "any port"
  wildcard.
- Hosts match **exactly**, case-insensitively. `github.com:443` does not also
  allow `api.github.com:443` or `github.com.evil.tld:443`.
- A leading `*.` allows subdomains explicitly: `*.githubusercontent.com:443`
  covers `raw.githubusercontent.com` and `objects.githubusercontent.com`, but
  **not** the bare apex `githubusercontent.com` — list that separately if you
  need it too.
- `blocked_paths` refuses a path *prefix* on a host that's otherwise allowed —
  this is what lets `api.anthropic.com/v1/messages` work while
  `api.anthropic.com/api/event_logging` is refused, on the same hostname. It
  only works on hosts where HTTPS is being intercepted (see below); it can't
  apply to a `no_intercept` host.
- `no_intercept` lists hosts that should be tunnelled without TLS interception
  — for a client that pins its certificate and would otherwise break. A host
  here gets no path filtering; it's all-or-nothing.

**Editing takes effect immediately** — save the file and the very next request
uses the new rules. Nothing restarts: not your command, not the namespace, not
the proxy. If your edit doesn't parse, the *previous* working policy stays
active and `netjail status` will tell you the reload failed; if there's no
previous working policy at all (a broken file on first install), everything is
refused until it's fixed. There's no state where a bad edit accidentally opens
things up.

## Reading the logs

```bash
netjail logs
```

```
🛡️  api.anthropic.com/v1/messages ●
🛡️  api.anthropic.com/api/event_logging/v2/batch ○
    some-telemetry-host.example.com/collect ○
🛡️  registry.npmjs.org/some-package ●
```

- 🛡️ marks HTTPS; a plain-HTTP request has no shield, indented to match
- `●` filled = allowed, `○` hollow = blocked — chosen so the difference
  survives colour being stripped (copy-pasting the output, piping to a file,
  or just not being able to see red vs. green)

```bash
netjail logs --verbose
```

```
14:02:11 PASS  GET    api.anthropic.com/v1/messages
14:02:12 BLOCK POST   api.anthropic.com/api/event_logging/v2/batch  blocked_path
14:02:14 BLOCK GET    some-telemetry-host.example.com/collect       host_not_whitelisted
```

```bash
netjail logs --json
```

Raw newline-delimited JSON, one decision per line — for piping into `jq` or
anything else.

**What's never logged, anywhere, under any flag:** query parameters, request or
response bodies, cookies, `Authorization` headers, API keys. This is enforced
structurally — the code path that writes a log line has no way to receive that
data in the first place, not just a filter that's supposed to strip it. Only
the host, the path (with the query already gone), the method, and the
allow/block decision are ever recorded.

## Certificates and HTTPS filtering

To filter *paths* on an HTTPS host (not just decide whether the host is
reachable at all), the proxy has to terminate TLS, which means it needs a
certificate the sandboxed process will trust. `netjail install` generates one
local CA for this, once, in `~/.config/netjail/ca/`.

**Your system's trust store is never modified.** Trust is granted only to
processes launched through `netjail`, two ways:

1. Inside the sandbox, the default system trust bundle itself is replaced with
   one that includes the netjail CA (this happens in a private, per-process
   view of the filesystem — nothing outside the sandbox sees it). This is what
   makes tools work with zero configuration.
2. As a fallback/convenience, the usual environment variables are set too:
   `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`,
   `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`, and a few others.

A client that pins its own certificate (ignores the trust store and
environment entirely) will fail to connect rather than silently bypass
filtering. Add it to `no_intercept` in the policy to let it through untouched
— you lose path filtering on that host, but the connection works.

## Common workflows

**Running an AI coding agent** (an AI coding agent, or any other CLI tool that calls
out to APIs on your behalf):
```bash
netjail some-cli
```

**Trying an unfamiliar CLI tool or script before trusting it fully:**
```bash
netjail run ./unfamiliar-tool --some-flag
netjail logs         # watch what it actually reaches for
```

**Installing dependencies you don't want silently phoning home:**
```bash
netjail run npm install
netjail run pip install -r requirements.txt
```

**Iterating on the policy itself:**
```bash
netjail shell
# work normally; anything unlisted shows up blocked in `netjail logs`
netjail policy allow the-host-you-actually-need.example.com:443
```

**Checking what a process would reach, without committing to a policy yet:**
Leave the policy minimal, run the thing, and read `netjail logs --verbose` —
every attempt is recorded with its reason, whether or not you've allowed it
yet.

## Troubleshooting

**`netjail run` refuses to launch, "containment not verified"**
Something in the five containment layers isn't in place. Run `netjail check`
for which one, or `sudo netjail check` to include the checks that read the
live firewall rules (those need root to read, not to pass). This refusal has
no override flag — if containment can't be verified, nothing launches.

**A command that worked outside the sandbox fails inside it**
Almost always a host that isn't in the policy yet. `netjail logs --verbose` in
another terminal while you retry will show the exact host and reason.

**HTTPS works for `curl` but a Python (or other) script gets a certificate
error**
Rebuild/reinstall — this exact issue was found and fixed during development
(see `docs/netjail-design.md`'s changelog if you're curious why it happened).
If it recurs, `netjail setup-ca --rotate` regenerates the CA from scratch.

**The proxy service isn't running**
```bash
systemctl --user status netjail-proxy
journalctl --user -u netjail-proxy -n 50
```

**`sudo netjail check` fails a check that `netjail check` (no sudo) passes**
The unprivileged checks are the ones that matter for daily use — they make
real connection attempts. The `sudo` ones only add three assertions that read
the live nftables ruleset directly, useful after a namespace rebuild.

**Something is being blocked and you don't recognize the hostname**
That's usually the point — it's telemetry, an update check, or an analytics
call you never explicitly allowed. `netjail logs` shows exactly what tried to
reach out and how often; decide from there whether to allow it or leave it
blocked.

## Uninstall

```bash
systemctl --user stop netjail-proxy     # sandboxed processes lose all connectivity
sudo systemctl stop netjail-net         # tears down the namespace, veth, firewall rules
sudo make uninstall                     # removes binaries and the system unit
```

Your policy and CA in `~/.config/netjail/` are left in place — delete that
directory by hand if you want them gone too.

## Known limitations

Read this before treating netjail as a boundary against a determined,
targeted adversary — it's a strong control against the ordinary risks (an
untrusted script, a compromised dependency, an agent phoning home to a host
you never approved), not an airtight one:

- **No filesystem isolation, by design.** A sandboxed process can *read*
  anything you can read — SSH keys, `.env` files, cloud credentials. netjail
  stops data from *leaving* over the network; it does not stop it being read.
- **A host you've allowed is still fully allowed.** If `api.anthropic.com` is
  in your policy, data can be smuggled inside a request to it. This filters
  *destinations*, not intent.
- **Unix sockets under `/run` are shared with the host**, because there's no
  mount namespace. netjail blocks the specific sockets known to be an escape
  route on an ordinary workstation (Docker, Podman, containerd, snapd, the
  session/system D-Bus, systemd-resolved, avahi, libvirt) by making them
  unreachable inside the sandbox — but this is a deny-list, not a boundary. A
  host daemon not on that list, reachable over a socket, with the ability to
  make its own outbound connections, would still be an escape.
- **Only ports 80 and 443 are redirected through the proxy.** SSH-based git
  remotes and anything else on a different port simply have no route; switch
  to HTTPS remotes.
- **The sandbox has its own loopback interface.** It cannot reach services
  listening on the host's `127.0.0.1`.
- **A certificate-pinned client fails rather than bypasses filtering** — see
  [Certificates and HTTPS filtering](#certificates-and-https-filtering).

## Platform support

**Linux only**, and this isn't a missing feature — it's what network
namespaces, veth pairs, and nftables *are*: Linux kernel primitives with no
macOS (or Windows) equivalent. The entire design — sharing your real
filesystem while still holding a hard containment boundary — depends on them.

The only way to get equivalent networking primitives on macOS is a Linux
virtual machine, which reintroduces exactly the tradeoff this tool exists to
avoid: your files would need to be shared into the VM rather than genuinely
being your host filesystem, which is precisely the container/VM friction that
motivated building this in the first place. So rather than offer a "works on
macOS" story that quietly gives up the thing that makes this different from
Docker, `./install.sh` on macOS explains this and stops rather than
pretending to work.
