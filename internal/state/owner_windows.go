//go:build windows

package state

import "os"

// PreserveFileOwner is a no-op on Windows.
func PreserveFileOwner(_ *os.File, _ string) error {
	return nil
}
