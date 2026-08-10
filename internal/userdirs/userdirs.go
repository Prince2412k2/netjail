// Package userdirs locates the invoking user's configuration and runtime
// directories, including when the process has been elevated with sudo.
//
// This exists because os.UserHomeDir reads $HOME, and sudo sets $HOME to /root.
// Any code that used it directly would look for the operator's policy, CA and
// event socket in root's home and quietly find nothing — which is how
// `sudo netjail check` came to skip the two checks that read the policy while
// reporting everything else as fine.
//
// The rule applied here: a tool run with sudo is still acting on behalf of the
// person who invoked it, so it should read that person's configuration.
package userdirs

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
)

// invokingUserHome returns the home directory of the person who ran the command,
// following SUDO_USER when the process has been elevated.
//
// SUDO_USER is trusted here, and that is safe: nothing in this package grants
// privilege, and the worst a forged value can do is make the tool read a different
// user's policy file — which it can only do if it already has permission to read
// it. Everything privileged in this system lives in netjail-enter and netsetup, neither
// of which consults this package.
func invokingUserHome() (string, error) {
	if os.Geteuid() == 0 {
		if name := os.Getenv("SUDO_USER"); name != "" && name != "root" {
			u, err := user.Lookup(name)
			if err != nil {
				return "", fmt.Errorf("userdirs: looking up SUDO_USER %q: %w", name, err)
			}
			return u.HomeDir, nil
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("userdirs: locating home directory: %w", err)
	}
	return home, nil
}

// ConfigDir returns ~/.config/netjail for the invoking user.
func ConfigDir() (string, error) {
	home, err := invokingUserHome()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "netjail"), nil
}

// PolicyPath returns the policy file for the invoking user.
func PolicyPath() (string, error) {
	dir, err := ConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "policy.json"), nil
}

// CADir returns the CA directory for the invoking user.
func CADir() (string, error) {
	dir, err := ConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "ca"), nil
}

// RuntimeDir returns the per-user runtime directory for netjail state.
//
// It refuses to fall back to /tmp: a world-writable directory is the wrong place
// for the event socket and for a file that shapes how a shell starts, and an unset
// XDG_RUNTIME_DIR is a broken session rather than something to work around.
//
// Under sudo, XDG_RUNTIME_DIR either names root's directory or is absent, so the
// invoking user's is derived from their uid instead — the events socket belongs to
// them, not to root.
func RuntimeDir() (string, error) {
	if os.Geteuid() == 0 {
		if uid := os.Getenv("SUDO_UID"); uid != "" {
			if _, err := strconv.Atoi(uid); err != nil {
				return "", fmt.Errorf("userdirs: SUDO_UID %q is not a number", uid)
			}
			return filepath.Join("/run/user", uid, "netjail"), nil
		}
	}
	base := os.Getenv("XDG_RUNTIME_DIR")
	if base == "" {
		return "", fmt.Errorf("userdirs: XDG_RUNTIME_DIR is not set; refusing to fall back to a world-writable directory")
	}
	return filepath.Join(base, "netjail"), nil
}
