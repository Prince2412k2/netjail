package runner

import (
	"flag"
	"fmt"
	"io"

	"github.com/gateway/netjail/internal/api"
	"github.com/gateway/netjail/internal/profile"
)

// profileUsage is printed on a usage error (no subcommand, unknown subcommand, or a
// malformed subcommand invocation). It documents every `netjail profile` subcommand.
const profileUsage = `usage: netjail profile <command> [args]

commands:
  create <name> [--allow entry]... [--log-dns] [--log-connections]
                          create a profile from allowlist entries
  list                    list saved profiles, one name per line
  show <name>             print a profile's allow entries and logging flags
  delete <name>           delete a profile
  validate <name>         validate a profile's entries (exit 0 if valid)

Profiles live under ~/.config/netjail/profiles/<name>.yaml (honoring XDG_CONFIG_HOME).
`

// ProfileCmd implements `netjail profile <subcommand>` (FR-011, FR-202). Exit codes:
// 0 success, 2 usage error (bad/unknown subcommand or arguments), 1 runtime error
// (profile not found, invalid entry, disk failure). It never calls os.Exit so the whole
// command surface stays unit-testable; the caller in cmd/netjail turns the code into one.
func ProfileCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, profileUsage)
		return 2
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "create":
		return profileCreate(rest, stdout, stderr)
	case "list":
		return profileList(rest, stdout, stderr)
	case "show":
		return profileShow(rest, stdout, stderr)
	case "delete":
		return profileDelete(rest, stdout, stderr)
	case "validate":
		return profileValidate(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "netjail: unknown profile command %q\n\n", sub)
		fmt.Fprint(stderr, profileUsage)
		return 2
	}
}

// profileCreate handles `netjail profile create <name> [--allow entry]... [--log-*]`.
// The name is the first positional; flags follow it (Go's flag package stops parsing at
// the first non-flag token, so the name must lead for --allow flags to be seen).
func profileCreate(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "netjail: profile create requires a <name>")
		return 2
	}
	name := args[0]

	var allow stringSlice
	fs := flag.NewFlagSet("profile create", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Var(&allow, "allow", "allow an IP, CIDR, domain, or *.domain wildcard (repeatable)")
	logDNS := fs.Bool("log-dns", false, "record DNS queries for runs using this profile")
	logConns := fs.Bool("log-connections", false, "record connection attempts for runs using this profile")
	if err := fs.Parse(args[1:]); err != nil {
		fmt.Fprintln(stderr, "netjail:", err)
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "netjail: unexpected argument %q — give each allowlist entry its own --allow (e.g. --allow a --allow b)\n", fs.Arg(0))
		return 2
	}

	logging := api.Logging{DNS: *logDNS, Connections: *logConns}
	if err := profile.CreateFromAllow(name, allow, logging); err != nil {
		fmt.Fprintln(stderr, "netjail:", err)
		return 1
	}
	fmt.Fprintf(stdout, "created profile %q\n", name)
	return 0
}

// profileList handles `netjail profile list`, printing one profile name per line.
func profileList(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintf(stderr, "netjail: profile list takes no arguments (unexpected %q)\n", args[0])
		return 2
	}
	names, err := profile.List()
	if err != nil {
		fmt.Fprintln(stderr, "netjail:", err)
		return 1
	}
	for _, n := range names {
		fmt.Fprintln(stdout, n)
	}
	return 0
}

// profileShow handles `netjail profile show <name>`, printing the resolved allow entries
// (with their classified kind) and the logging flags.
func profileShow(args []string, stdout, stderr io.Writer) int {
	name, code := singleName("show", args, stderr)
	if code != 0 {
		return code
	}
	p, err := profile.Load(name)
	if err != nil {
		fmt.Fprintln(stderr, "netjail:", err)
		return 1
	}
	fmt.Fprintln(stdout, "allow:")
	if len(p.Allow) == 0 {
		fmt.Fprintln(stdout, "  (none)")
	}
	for _, e := range p.Allow {
		fmt.Fprintf(stdout, "  %s (%s)\n", e.Raw, kindString(e.Kind))
	}
	fmt.Fprintf(stdout, "logging: dns=%t connections=%t\n", p.Logging.DNS, p.Logging.Connections)
	return 0
}

// profileDelete handles `netjail profile delete <name>`.
func profileDelete(args []string, stdout, stderr io.Writer) int {
	name, code := singleName("delete", args, stderr)
	if code != 0 {
		return code
	}
	if err := profile.Delete(name); err != nil {
		fmt.Fprintln(stderr, "netjail:", err)
		return 1
	}
	fmt.Fprintf(stdout, "deleted profile %q\n", name)
	return 0
}

// profileValidate handles `netjail profile validate <name>`, exiting 0 when the profile's
// entries all parse and non-zero (with a naming error) otherwise.
func profileValidate(args []string, stdout, stderr io.Writer) int {
	name, code := singleName("validate", args, stderr)
	if code != 0 {
		return code
	}
	if err := profile.Validate(name); err != nil {
		fmt.Fprintln(stderr, "netjail:", err)
		return 1
	}
	fmt.Fprintf(stdout, "profile %q is valid\n", name)
	return 0
}

// singleName extracts exactly one positional <name> for the show/delete/validate
// subcommands, returning a non-zero usage code (2) when it is missing or over-supplied.
func singleName(sub string, args []string, stderr io.Writer) (string, int) {
	if len(args) == 0 {
		fmt.Fprintf(stderr, "netjail: profile %s requires a <name>\n", sub)
		return "", 2
	}
	if len(args) > 1 {
		fmt.Fprintf(stderr, "netjail: profile %s takes a single <name> (unexpected %q)\n", sub, args[1])
		return "", 2
	}
	return args[0], 0
}

// kindString renders an api.EntryKind for `profile show`.
func kindString(k api.EntryKind) string {
	switch k {
	case api.EntryIP:
		return "ip"
	case api.EntryCIDR:
		return "cidr"
	case api.EntryDomain:
		return "domain"
	case api.EntryWildcard:
		return "wildcard"
	default:
		return "unknown"
	}
}
