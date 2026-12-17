//go:build !windows

package agentconnector

import (
	"errors"
	"os"
)

// ReadPasswordFile reads a regular password file inaccessible to group/other users.
func ReadPasswordFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("password file must be regular and inaccessible to group/other users")
	}
	if info.Size() > 1026 {
		return nil, errors.New("password file is too large")
	}
	return os.ReadFile(path)
}
