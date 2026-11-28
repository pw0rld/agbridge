//go:build !windows

package main

import (
	"fmt"
	"syscall"
)

// chownPathNoFollow opens path with O_NOFOLLOW and calls fchown on the open
// descriptor so symlink or hardlink swaps between Lstat and chown cannot
// redirect ownership to arbitrary files (TOCTOU-safe, S-6).
func chownPathNoFollow(path string, uid, gid int) error {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open nofollow %q: %w", path, err)
	}
	defer syscall.Close(fd)

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return fmt.Errorf("fstat %q: %w", path, err)
	}
	ftype := st.Mode & syscall.S_IFMT
	switch ftype {
	case syscall.S_IFDIR:
	case syscall.S_IFREG:
		if st.Nlink > 1 {
			return fmt.Errorf("refusing to chown hardlinked file %q (nlink=%d)", path, st.Nlink)
		}
	default:
		return fmt.Errorf("refusing to chown irregular file %q (mode=%#o)", path, st.Mode)
	}
	if err := syscall.Fchown(fd, uid, gid); err != nil {
		return fmt.Errorf("fchown %q: %w", path, err)
	}
	return nil
}

func chownDirNoFollow(path string, uid, gid int) error {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open dir nofollow %q: %w", path, err)
	}
	defer syscall.Close(fd)
	if err := syscall.Fchown(fd, uid, gid); err != nil {
		return fmt.Errorf("fchown dir %q: %w", path, err)
	}
	return nil
}
