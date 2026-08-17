# netjail

Run **any command** with only its networking sandboxed. Same filesystem, same
user, same `$HOME`, same binaries, same environment — no container, no VM, no
copied files. The only thing restricted is what the process (and everything it
spawns) can reach on the network, enforced by a real Linux network namespace
with a local filtering proxy that can allow or refuse individual HTTPS paths,
not just whole hosts.

```bash
./install.sh

netjail run pytest
netjail run npm install
netjail run some-ai-coding-agent
netjail shell
```

**Full manual: [MANUAL.md](MANUAL.md).** Architecture, threat model, and every
containment layer's rationale: [docs/netjail-design.md](docs/netjail-design.md).

Linux only — see MANUAL.md's [Platform support](MANUAL.md#platform-support)
for why that's a real constraint, not an oversight.

## Why not a container

A container solves this by giving the process a different filesystem. That
means volume mounts for anything it needs to touch, copies of binaries it
needs to run, and a persistent decision about what's inside the image. netjail
instead gives the process a different *network* — namespace, veth pair,
nftables default-drop, all independent of the filesystem — so it keeps using
your real files, your real toolchain, your real `$HOME`, unmodified. Only the
network is different.

## Legacy backend

An earlier implementation (`netjail-legacy` / `netjaild-legacy`, source at
`cmd/netjail-legacy` and `cmd/netjaild-legacy`) enforced egress with a cgroup
v2 + nftables IP allowlist instead of a network namespace. It's superseded and
not built by the default `Makefile`: it runs in the *host* network namespace,
so flushing its own nftables table restores full Internet access, and its
allowlist is IP-granular so it can't express per-path rules the way the
current backend can. Kept for reference — see `packaging/INSTALL-legacy.md`
if you need it.
