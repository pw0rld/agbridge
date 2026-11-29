//go:build windows

package main

import (
	"fmt"
	"os"
)

func chownPathNoFollow(path string, uid, gid int) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to chown symlink %q", path)
	}
	return os.Lchown(path, uid, gid)
}

func chownDirNoFollow(path string, uid, gid int) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("refusing to chown non-directory %q", path)
	}
	return os.Lchown(path, uid, gid)
}
