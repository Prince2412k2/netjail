package runner

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/gateway/netjail/internal/api"
	"github.com/gateway/netjail/internal/policy"
)

// ErrMissingSeparator is returned when a command line has no "--" separating flags
// from the target command.
var ErrMissingSeparator = errors.New("netjail: missing \"--\" before the target command")

// ErrEmptyTarget is returned when "--" is present but no target command follows it.
var ErrEmptyTarget = errors.New("netjail: no target command given after \"--\"")

// splitTarget splits args on the first "--" into flag args and target argv, per
// FR-001a (everything after "--" is the target's own argv, untouched).
func splitTarget(args []string) (flagArgs, target []string, err error) {
	for i, a := range args {
		if a == "--" {
			target = args[i+1:]
			if len(target) == 0 {
				return nil, nil, ErrEmptyTarget
			}
			return args[:i], target, nil
		}
	}
	return nil, nil, ErrMissingSeparator
}

// stringSlice collects repeated --allow flags.
type stringSlice []string

func (s *stringSlice) String() string { return fmt.Sprint([]string(*s)) }
func (s *stringSlice) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// RunFlags holds the parsed flags for `netjail run` (before the "--").
type RunFlags struct {
	Allow  []string
	Policy string
	Log    string
}

// ParseRunFlags splits args into flags and target argv and parses the `run` flags.
func ParseRunFlags(args []string) (RunFlags, []string, error) {
	flagArgs, target, err := splitTarget(args)
	if err != nil {
		return RunFlags{}, nil, err
	}

	var allow stringSlice
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Var(&allow, "allow", "allow an IP, CIDR, domain, or *.domain wildcard (repeatable)")
	policyPath := fs.String("policy", "", "path to a --policy YAML file")
	logPath := fs.String("log", "", "path to write the JSONL connection log")
	if err := fs.Parse(flagArgs); err != nil {
		return RunFlags{}, nil, fmt.Errorf("netjail: %w", err)
	}
	if fs.NArg() > 0 {
		return RunFlags{}, nil, fmt.Errorf("netjail: unexpected argument %q before \"--\" — give each allowlist entry its own --allow (e.g. --allow a --allow b), and put the target command after \"--\"", fs.Arg(0))
	}

	return RunFlags{Allow: allow, Policy: *policyPath, Log: *logPath}, target, nil
}

// ObserveFlags holds the parsed flags for `netjail observe` (before the "--").
type ObserveFlags struct {
	Log string
}

// ParseObserveFlags splits args into flags and target argv and parses the `observe` flags.
func ParseObserveFlags(args []string) (ObserveFlags, []string, error) {
	flagArgs, target, err := splitTarget(args)
	if err != nil {
		return ObserveFlags{}, nil, err
	}

	fs := flag.NewFlagSet("observe", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	logPath := fs.String("log", "", "path to write the JSONL connection log")
	if err := fs.Parse(flagArgs); err != nil {
		return ObserveFlags{}, nil, fmt.Errorf("netjail: %w", err)
	}
	if fs.NArg() > 0 {
		return ObserveFlags{}, nil, fmt.Errorf("netjail: unexpected argument %q before \"--\" — put the target command after \"--\"", fs.Arg(0))
	}

	return ObserveFlags{Log: *logPath}, target, nil
}

// BuildPolicy merges the --allow flags and an optional --policy file into one policy,
// per FR-009 (allowlist via repeated --allow, or a policy file, or both).
func BuildPolicy(allow []string, policyPath string) (api.Policy, error) {
	fromFlags, err := policy.Parse(allow)
	if err != nil {
		return api.Policy{}, err
	}
	if policyPath == "" {
		return fromFlags, nil
	}
	fromFile, err := policy.LoadFile(policyPath)
	if err != nil {
		return api.Policy{}, err
	}
	return policy.Merge(fromFlags, fromFile), nil
}
