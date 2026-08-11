# netjail (`netjail`)

Run any command with **only its network isolated**. Same filesystem, same user,
same `$HOME`, same binaries, same `~/.agent-config`. Every child process is contained
automatically.

```bash
netjail run some-cli                # an AI coding agent, sandboxed
netjail shell                 # a sandboxed shell; your bashrc runs normally
netjail run npm install       # anything
netjail logs                  # watch what it reaches for, live
```

Plain `some-cli` is untouched. Nothing named `some-cli` is placed on `$PATH`.

## Install

```bash
make build
sudo make install
sudo systemctl enable --now netjail-net
netjail install
netjail check
```

In order: build as your normal user; install binaries, the capability and the
system unit; create the namespace and firewall; write the policy, generate the CA
and start the proxy; verify. Commands are given without trailing comments on
purpose — `make` and `fish` both treat a `#` on a command line as an argument, which
silently skips the step.

Build and install are separate on purpose: `sudo make install` does not compile,
because building as root writes root-owned files into your Go cache and needs the
toolchain on root's `PATH`, which `sudo`'s `secure_path` usually strips.

## How it holds

```
  some-cli + every child
        │
        ▼
  netns netjail          10.99.7.2/30
   nft: output DROP, only the proxy reachable
   nft: 80→47080  443→47443  53→47053
        │ veth
        ▼
  netjail0 10.99.7.1/30     ← host-local endpoint, NOT a router
   forwarding=0 · forward DROP · no masquerade
        │
        ▼
  csd  (your user, no privileges)
   :47080 http   :47443 https+MITM   :47053 dns
        │
        ▼
  Internet
```

The namespace's default route points at the host's own veth address. That address
forwards nothing, so the only destination reachable from inside is a socket `csd`
is listening on.

**Five independent layers.** The first two are inside the namespace; the last three
are on the host, which is what makes deleting the namespace firewall insufficient:

| | Layer |
|---|---|
| L1 | namespace nft `output` chain, `policy drop` |
| L2 | namespace nft redirect of 80/443/53 to the proxy |
| L3 | `net.ipv4.conf.netjail0.forwarding = 0` |
| L4 | host `netjail_host_guard` forward drops |
| L5 | no masquerade rule matches `10.99.7.0/30` |

`netjail run` refuses to launch unless containment verifies, and there is no override
flag. The preflight does not read rules — it makes a real connection attempt from
inside the namespace and requires it to fail.

## Policy

`~/.config/netjail/policy.json`

```json
{
  "whitelist": [
    "api.anthropic.com:443",
    "downloads.example.com:443",
    "*.githubusercontent.com:443"
  ],
  "blocked_paths": [
    { "host": "api.anthropic.com", "path_prefix": "/api/event_logging" }
  ],
  "no_intercept": ["pinned-host.example:443"]
}
```

Semantics, precisely:

- **The port is mandatory.** `example.com` is a validation error, not "any port".
- **Hosts match exactly**, case-insensitively, trailing root dot stripped.
  `github.com:443` does not match `api.github.com:443` or
  `github.com.attacker.tld:443`.
- **Wildcards need explicit `*.`** — `*.example.com` matches `a.example.com` and
  `a.b.example.com`, but **not** the apex `example.com`, which must be listed
  separately. `notexample.com` and `evil-example.com` never match.
- **`path_prefix` is a literal string prefix**, so a rule on `/api/event_logging`
  also blocks `/api/event_loggingX`. Deliberate: over-blocking breaks a request
  visibly and gets the rule fixed, under-blocking exfiltrates silently. Paths are
  query-stripped, percent-decoded and cleaned first, so
  `/api/event_logging/%2e%2e/event_logging/x` cannot slip past.
- **`no_intercept`** hosts are tunnelled without TLS interception, for
  certificate-pinned services. They must also appear in `whitelist`, and a policy
  that puts a path rule on one is rejected rather than silently ineffective.
- **Unknown top-level keys are errors.** A typo like `"whitelst"` must not become a
  silently empty allowlist.

Decision order:

```
no policy loaded          → block (policy_unavailable)
host:port not whitelisted → block (host_not_whitelisted)
host in no_intercept      → allow, tunnel, no path inspection
path matches a rule       → block (blocked_path)
otherwise                 → allow
```

### Hot reload

Save the file; the next request uses it. Nothing restarts — not the agent, not the
namespace, not the proxy.

- The new policy is fully compiled and validated **before** it replaces the old one.
- A broken edit keeps the previous policy and logs `POLICY RELOAD FAILED`.
- A broken policy with no previous good one denies everything.
- Firewall rules are never touched by a reload, so enforcement is never relaxed
  mid-swap.
- A request takes one snapshot and holds it, so its host check and path check can
  never disagree.

`netjail policy allow api.example.com:443` appends an entry, validating the result
before writing it. `SIGHUP` forces a reload.

## Logs

```bash
netjail logs              # minimal
netjail logs --verbose
netjail logs --json
```

Minimal mode:

```
🛡️  downloads.example.com/example-releases/2.1.226/linux-x64/some-cli ●
🛡️  api.anthropic.com/v1/messages ●
🛡️  api.anthropic.com/api/event_logging/v2/batch ○
    http-intake.logs.us5.datadoghq.com/api/v2/logs ○
```

Shield = TLS; plain HTTP is indented by the same width so both start in one column.
**Filled green `●` passed, hollow red `○` blocked.** No `[PASS]`/`[BLOCK]` text.

The dot differs in shape as well as colour deliberately. Colour alone was the first
design and it failed the moment output was copied into a message: the escapes are
stripped, every line looks the same, and the log stops meaning anything. The same
applies to piping to a file and to anyone who cannot distinguish red from green.

Verbose:

```
09:51:22 PASS  POST   api.anthropic.com/v1/messages
09:51:23 BLOCK POST   api.anthropic.com/api/event_logging/v2/batch  blocked_path
09:51:24 BLOCK POST   http-intake.logs.us5.datadoghq.com/api/v2/logs  host_not_whitelisted
```

### What is never recorded

Query parameters are removed **before** the logging layer can see them — the
guarantee is structural, not a matter of care. `internal/events` imports nothing
from `net/http`, so no type in it can hold a header, a body or a raw URL, and there
is no code path by which a query string could be persisted.

Never stored: query parameters, fragments, request or response bodies, any header,
`Authorization`, cookies, API keys, proxy credentials.

Events live in `$XDG_RUNTIME_DIR/netjail/` — per-user, mode 0600, on tmpfs,
cleared at logout. Never `/tmp`; if `XDG_RUNTIME_DIR` is unset the proxy refuses to
start rather than fall back somewhere world-writable.

`netjail logs` reads a unix socket rather than tailing the file, so it gets a backlog and
then every new event with no polling, and rotation cannot make it silently miss
anything.

## Protocol behaviour

| Protocol | Behaviour |
|---|---|
| HTTP (80) | host + path filtered |
| HTTPS (443) | host filtered from `CONNECT`/SNI **before any upstream contact**; TLS intercepted; path filtered before forwarding |
| WebSocket | handshake URL is host + path filtered; frames relayed uninspected after `101` |
| HTTP/2 | client side is HTTP/1.1 by ALPN; upstream may be h2 |
| QUIC / HTTP3 | UDP dropped → clients fall back to TCP and are filtered. **No bypass.** |
| DNS | sinkholed: every A query answers with the proxy address, AAAA is NODATA, all other types NOTIMP. `netjail-enter` bind-mounts the namespace `resolv.conf` so resolvers are pointed at the stub, and blocks the host resolver sockets so an nsswitch module cannot route around it. |
| Raw TCP, other ports | dropped (includes SSH, SMTP, Postgres, Redis) |
| Raw TCP to an IP on 443 | redirected to the proxy; no SNI → `unsupported_protocol`, closed |
| UDP, any port but 53 | dropped |
| Apps ignoring `HTTP_PROXY` | the namespace redirect catches 80/443 anyway — filtered identically |
| IPv6 | no address, no route, dead |
| `127.0.0.1` | the sandbox has its **own** loopback; host services are unreachable |

Proxy environment variables are an optimisation, not a control. Nothing in
containment depends on one surviving your dotfiles.

## CA trust

`netjail install` generates a CA in `~/.config/netjail/ca/`. **The host trust
store is never modified.**

Trust reaches the sandboxed process two ways, because one is not enough:

1. **The default trust path is replaced.** `netjail-enter` bind-mounts the sandbox bundle
   over `/etc/ssl/certs/ca-certificates.crt` inside the process's private mount
   namespace. Anything reading the system store — Python's `ssl`, the OpenSSL CLI,
   most C programs — verifies intercepted TLS with no environment cooperation at
   all. The host's file is untouched; the mount is private and cannot propagate.
2. **Environment variables**, as a convenience for tools with their own paths:
   `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`,
   `NODE_EXTRA_CA_CERTS`, `DENO_CERT`, `CARGO_HTTP_CAINFO`, `AWS_CA_BUNDLE`.

The first exists because the second is not reliable. Environment variables are set
before exec, so anything started afterwards can overwrite them — and something did:
`SSL_CERT_FILE` was found reset to the system bundle inside a live sandbox, so curl
kept working from `CURL_CA_BUNDLE` while Python failed with
`CERTIFICATE_VERIFY_FAILED` on the same request through the same proxy.

The bundle is the system roots **plus** ours, so a sandboxed tool does not lose
trust in the public Internet. Upstream connections are verified in full against the
system roots — interception does not weaken the connection the data travels over.

Java (`cacerts`) and Firefox/Chrome (NSS) do not read these variables. A
certificate-pinned client will **fail** rather than bypass; add it to
`no_intercept` to tunnel it by SNI without path filtering.

## Privilege model

```
you → netjail run          unprivileged
      netjail-enter        cap_sys_admin+ep, ~140 lines: setns, drop all caps, exec
      your command    your uid, your cwd, your $HOME
       └── children inherit the namespace automatically
```

`netjail-enter` is the entire privileged surface. It carries a file capability rather
than the setuid bit, takes no configuration, hardcodes the namespace path, and
touches nothing from argv until after every capability is gone. Changing the
namespace name requires rebuilding it — deliberate, because runtime configuration
would mean parsing a file while holding `CAP_SYS_ADMIN`.

`csd` runs as you with no capabilities; every port it binds is above 1024, which is
why the namespace redirects 53/80/443 to them.

Escaping needs `CAP_SYS_ADMIN` in the initial user namespace, which an unprivileged
process does not have. `unshare -n` gives a *more* restricted namespace; `nsenter
-t 1 -n` gives `EPERM`.

## `netjail check`

Fourteen assertions. The static ones prove rules exist; the live ones prove packets
actually die and requests are actually refused.

```bash
netjail check          # everything runnable unprivileged
sudo netjail check     # adds the three nftables ruleset inspections
```

The one that matters most, run by hand:

```bash
netjail run python3 -c 'import socket; socket.create_connection(("1.1.1.1",443),3)'
sudo ip netns exec netjail nft flush ruleset   # delete the namespace firewall
netjail run python3 -c 'import socket; socket.create_connection(("1.1.1.1",443),3)'
sudo systemctl restart netjail-net
```

Both must fail. The second proves the host layers carry the invariant alone.

## Verified

Confirmed on Ubuntu, kernel 6.8.0-136-generic, against a live an AI coding agent session.
`netjail check`: ten of ten runnable assertions pass.

Real decisions from the event log:

```
blocked_path
    api.anthropic.com/api/event_logging
    api.anthropic.com/api/event_logging/v2/batch
    api.anthropic.com/api/telemetry/metrics
host_not_whitelisted
    http-intake.logs.us5.datadoghq.com/
    otel.vaanilabs.ai/
    backboard.railway.com/
allowed
    api.anthropic.com/v1/messages
    api.anthropic.com/v1/mcp_servers
    api.github.com/repos/railwayapp/cli/releases/latest
```

Telemetry blocked and the API working on the *same hostname* is only possible
because TLS is intercepted; an SNI-only proxy could not separate them.

Direct connection attempts, by hand:

| | Result |
|---|---|
| `create_connection(("1.1.1.1",443))` | `ConnectionRefused` — redirected to the proxy, which had no listener yet |
| same, with the namespace ruleset flushed | `TimeoutError` — the packet left and died on the host |
| `curl https://api.anthropic.com/v1/messages` | `405` — reached the origin |
| `curl https://api.anthropic.com/api/event_logging/v2/batch` | `403` |
| `curl https://example.com/` | connection closed |

The privacy guarantee was checked against the whole accumulated log: no `?`, no
`api_key`, no `token=`, no `sk-ant` anywhere in it.

Escape attempts from inside the sandbox, and the same commands on the host, to show
the block is scoped to the sandboxed process and does not disturb the machine:

| Attempt | Inside `netjail run` | On the host |
|---|---|---|
| `docker version` | `Cannot connect to the Docker daemon` | `29.5.3` |
| `systemd-run --user --wait true` | `Failed to connect to bus: Connection refused` | works |
| `gdbus call --session …` | `Error connecting: Could not connect` | works |
| `nsenter -t 1 -n true` | `Permission denied` | n/a |

Name resolution keeps working with those sockets blocked — `getent hosts
api.anthropic.com` returns `10.99.7.1`, the sinkhole — which was the risk worth
checking, since a resolver that failed instead of falling back would have broken
every glibc tool in the sandbox.

Namespace inheritance, by inode:

```
host          net:[4026531840]
netjail run bash   net:[4026532809]
grandchild    net:[4026532809]   ← identical to its parent
```

Hot reload, without restarting anything:

```
example.com -> 000              # not whitelisted
netjail policy allow example.com:443
example.com -> 200              # same proxy PID throughout
```

## Known limits

- **Unix sockets are not isolated by a network namespace.** `/run` is the same
  filesystem inside and out, so asking a host daemon to do the networking sidesteps
  the design entirely. `netjail-enter` now blocks the known vectors — docker, podman,
  containerd, snapd, the session and system D-Bus, systemd-resolved, avahi, libvirt
  — by bind-mounting `/dev/null` over each socket inside the process's private
  mount namespace. The host's own sockets are untouched; the mount is private.
- **Socket blocking is a deny-list, not a boundary.** The vectors that exist on an
  ordinary workstation are covered, but a host daemon that is not on the list, with
  a socket under `/run` and the ability to make outbound connections, is still an
  escape. Only hiding `/run` entirely would be a boundary, and that is the
  filesystem isolation this tool exists to avoid.
- **Blocking the user D-Bus has side effects.** A credential helper backed by
  libsecret cannot reach the keyring, so `git push` may prompt instead of reading a
  stored token. `systemd-run --user` — the reason it is blocked — stops working too.
- **`$SSH_AUTH_SOCK` is deliberately left reachable**, so commit signing keeps
  working. SSH egress is dropped at the firewall anyway, so the agent is not an
  exfiltration path.
- **The filesystem is not isolated**, by design. This stops data leaving; it does
  not stop it being read.
- **SSH git remotes fail** — only 80 and 443 are redirected. Use HTTPS remotes.
- **Host `localhost` services are unreachable** from the sandbox.
- **Pinned clients break** rather than bypass.
- **Allowed hosts are still allowed.** Data can be smuggled inside a permitted
  request to a permitted host; this filters destinations, not intent.

## Teardown

```bash
systemctl --user stop netjail-proxy   # sandbox loses all connectivity
sudo systemctl stop netjail-net       # removes namespace, veth, rules
sudo make uninstall
```

Setup is idempotent and self-healing: it tears down whatever it finds first,
installs rules before bringing links up, and tears itself down if its own
verification fails — so a crash never leaves a namespace that can route but cannot
filter.
