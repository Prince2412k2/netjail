package runner

import (
	"github.com/gateway/netjail/internal/policy"
)

// ValidateCmd implements `netjail validate <path>` (SC-012): load and validate a policy
// file with no daemon involved. Returns (0, nil) for a valid policy, or a non-zero exit
// code with the specific error for an invalid one. Returning (int, error) instead of
// calling os.Exit directly keeps this unit-testable.
func ValidateCmd(path string) (int, error) {
	pol, err := policy.LoadFile(path)
	if err != nil {
		return 1, err
	}
	if err := policy.Validate(pol); err != nil {
		return 1, err
	}
	return 0, nil
}
