//go:build !windows

package state

import (
	"errors"
	"os"
	"syscall"
)

func lockBridgeFile(f *os.File) error {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}
