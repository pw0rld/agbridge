//go:build !windows

package state

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

func statUIDGID(path string) (uid, gid int, ok bool) {
	fi, err := os.Lstat(path)
	if err != nil {
		return 0, 0, false
	}
	return fileInfoUIDGID(fi)
}

func fileInfoUIDGID(fi fs.FileInfo) (uid, gid int, ok bool) {
	if fi == nil {
		return 0, 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, 0, false
	}
	if st.Uid == 0 && st.Gid == 0 {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

func resolveOwnerWithStat(targetPath string, statFn func(string) (int, int, bool)) (uid, gid int, ok bool) {
	if targetPath == "" {
		return 0, 0, false
	}
	if u, g, found := statFn(targetPath); found {
		return u, g, true
	}
	dir := filepath.Dir(targetPath)
	if dir != "" {
		if u, g, found := statFn(dir); found {
			return u, g, true
		}
	}
	return 0, 0, false
}

// PreserveFileOwner ensures that when an administrative CLI command (such as
// `sudo agbridge issue-token` or `sudo agbridge gateway-revoke`) runs as root
// against a file or directory owned by a dedicated non-root service account
// (e.g. `agbridge:agbridge` in `/etc/agbridge`), newly written temp files and
// `.lock` files retain that non-root ownership instead of flipping to
// `root:root 0600` and locking out the running service.
func PreserveFileOwner(f *os.File, targetPath string) error {
	if f == nil || os.Geteuid() != 0 {
		return nil
	}
	uid, gid, ok := resolveOwnerWithStat(targetPath, statUIDGID)
	if !ok {
		return nil
	}
	return f.Chown(uid, gid)
}
