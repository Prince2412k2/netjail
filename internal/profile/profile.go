// Package profile manages named allowlist profiles stored as YAML files under
// ~/.config/netjail/profiles/<name>.yaml (honoring XDG_CONFIG_HOME). A profile file is
// schema-identical to an MVP-1 --policy file (an allow: list plus a logging: block), so
// parsing and validation are delegated to internal/policy; this package only owns the
// on-disk layout: naming, atomic writes, listing, and deletion.
package profile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/gateway/netjail/internal/api"
	"github.com/gateway/netjail/internal/policy"
	"gopkg.in/yaml.v3"
)

// ErrNotFound is returned by Load, Delete, and Validate when no profile with the given
// name exists on disk. Callers can test for it with errors.Is.
var ErrNotFound = errors.New("profile not found")

// nameRe accepts a safe filename stem: one or more ASCII letters, digits, dashes, or
// underscores, and nothing else. It rejects path separators, dots, and traversal (".."),
// so a name can never escape the profiles directory.
var nameRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// fileShape is the on-disk YAML layout, identical to internal/policy's --policy file.
type fileShape struct {
	Allow   []string `yaml:"allow"`
	Logging struct {
		DNS         bool `yaml:"dns"`
		Connections bool `yaml:"connections"`
	} `yaml:"logging"`
}

// Dir returns the profiles directory, ~/.config/netjail/profiles, honoring
// XDG_CONFIG_HOME when set.
func Dir() string {
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			home = "."
		}
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "netjail", "profiles")
}

// Path returns the file path for the named profile, after validating that the name is a
// safe filename stem.
func Path(name string) (string, error) {
	if err := validateName(name); err != nil {
		return "", err
	}
	return filepath.Join(Dir(), name+".yaml"), nil
}

func validateName(name string) error {
	if name == "" {
		return fmt.Errorf("invalid profile name %q: must not be empty", name)
	}
	if !nameRe.MatchString(name) {
		return fmt.Errorf("invalid profile name %q: only letters, digits, dash, and underscore are allowed (no path separators or dots)", name)
	}
	return nil
}

// Save writes the profile as YAML (allow entries by their Raw text plus the logging
// block), creating the profiles directory if missing. The write is atomic: it lands in a
// temp file in the same directory and is renamed into place, so a reader never sees a
// half-written profile.
func Save(name string, p api.Policy) error {
	path, err := Path(name)
	if err != nil {
		return err
	}

	var f fileShape
	f.Allow = make([]string, 0, len(p.Allow))
	for _, e := range p.Allow {
		f.Allow = append(f.Allow, e.Raw)
	}
	f.Logging.DNS = p.Logging.DNS
	f.Logging.Connections = p.Logging.Connections

	data, err := yaml.Marshal(&f)
	if err != nil {
		return fmt.Errorf("profile %q: marshaling: %w", name, err)
	}

	dir := Dir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("profile %q: creating profiles dir %s: %w", name, dir, err)
	}

	tmp, err := os.CreateTemp(dir, "."+name+"-*.tmp")
	if err != nil {
		return fmt.Errorf("profile %q: creating temp file in %s: %w", name, dir, err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath) // no-op once the rename below succeeds

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("profile %q: writing temp file %s: %w", name, tmpPath, err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return fmt.Errorf("profile %q: setting permissions on %s: %w", name, tmpPath, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("profile %q: syncing temp file %s: %w", name, tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("profile %q: closing temp file %s: %w", name, tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("profile %q: renaming into place %s: %w", name, path, err)
	}
	return nil
}

// Load reads and parses the named profile through policy.LoadFile. A missing profile is
// reported as ErrNotFound; a present but malformed one yields a parse error naming the
// offending entry.
func Load(name string) (api.Policy, error) {
	path, err := Path(name)
	if err != nil {
		return api.Policy{}, err
	}
	p, err := policy.LoadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return api.Policy{}, fmt.Errorf("profile %q: %w", name, ErrNotFound)
		}
		return api.Policy{}, fmt.Errorf("profile %q: %w", name, err)
	}
	return p, nil
}

// List returns the names of all profiles, sorted. It returns an empty slice (and no
// error) when the profiles directory does not exist. Only files with the .yaml suffix
// whose stem is a valid profile name are reported, so every returned name is loadable.
func List() ([]string, error) {
	dir := Dir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return []string{}, nil
		}
		return nil, fmt.Errorf("listing profiles in %s: %w", dir, err)
	}

	names := []string{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		stem, ok := strings.CutSuffix(e.Name(), ".yaml")
		if !ok {
			continue
		}
		if validateName(stem) != nil {
			continue
		}
		names = append(names, stem)
	}
	sort.Strings(names)
	return names, nil
}

// Delete removes the named profile, returning ErrNotFound if it does not exist.
func Delete(name string) error {
	path, err := Path(name)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("profile %q: %w", name, ErrNotFound)
		}
		return fmt.Errorf("profile %q: deleting: %w", name, err)
	}
	return nil
}

// Validate loads the named profile and re-checks every allowlist entry via
// policy.Validate, returning a specific error naming the problem.
func Validate(name string) error {
	p, err := Load(name)
	if err != nil {
		return err
	}
	if err := policy.Validate(p); err != nil {
		return fmt.Errorf("profile %q: %w", name, err)
	}
	return nil
}

// CreateFromAllow parses the given raw allow entries into a policy, attaches the logging
// options, and saves it under name. It is the backing routine for
// `netjail profile create --allow ...`.
func CreateFromAllow(name string, allow []string, logging api.Logging) error {
	if err := validateName(name); err != nil {
		return err
	}
	p, err := policy.Parse(allow)
	if err != nil {
		return fmt.Errorf("profile %q: %w", name, err)
	}
	p.Logging = logging
	return Save(name, p)
}
