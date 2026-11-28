//go:build !windows

package state

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestResolveOwnerWithStatPreservesServiceUserOwnership(t *testing.T) {
	mockFS := map[string][2]int{
		"/etc/agbridge":               {999, 999},
		"/etc/agbridge/existing.json": {998, 998},
		"/etc/agbridge/rootfile.json": {0, 0},
		"/root":                       {0, 0},
	}
	statFn := func(p string) (int, int, bool) {
		ug, ok := mockFS[p]
		if !ok || (ug[0] == 0 && ug[1] == 0) {
			return 0, 0, false
		}
		return ug[0], ug[1], true
	}

	// 1. Existing non-root file keeps its own UID/GID.
	if uid, gid, ok := resolveOwnerWithStat("/etc/agbridge/existing.json", statFn); !ok || uid != 998 || gid != 998 {
		t.Fatalf("existing non-root file: got (%d,%d,%v), want (998,998,true)", uid, gid, ok)
	}
	// 2. New file in service-owned directory inherits directory UID/GID (e.g. sudo issue-token creating tokens.json).
	if uid, gid, ok := resolveOwnerWithStat("/etc/agbridge/tokens.json", statFn); !ok || uid != 999 || gid != 999 {
		t.Fatalf("new file in service dir: got (%d,%d,%v), want (999,999,true)", uid, gid, ok)
	}
	// 3. Previously root-owned file inside service-owned dir heals back to directory owner.
	if uid, gid, ok := resolveOwnerWithStat("/etc/agbridge/rootfile.json", statFn); !ok || uid != 999 || gid != 999 {
		t.Fatalf("root file in service dir: got (%d,%d,%v), want (999,999,true)", uid, gid, ok)
	}
	// 4. Root-owned directory produces no chown.
	if uid, gid, ok := resolveOwnerWithStat("/root/tokens.json", statFn); ok {
		t.Fatalf("root dir should be no-op, got (%d,%d,%v)", uid, gid, ok)
	}
}

func TestSaveGatewayPreservesDirectoryOwnerWhenRoot(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "svcdir")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(dir, "gateway-state.json")

	if os.Geteuid() == 0 {
		if err := os.Chown(dir, 65534, 65534); err != nil {
			t.Fatalf("chown dir to nobody: %v", err)
		}
	}

	if err := SaveGateway(statePath, &GatewayState{
		Version:   CurrentVersion,
		Listen:    ":8443",
		AuditPath: "/dev/null",
	}); err != nil {
		t.Fatal(err)
	}

	if os.Geteuid() == 0 {
		for _, p := range []string{statePath, statePath + ".lock"} {
			fi, err := os.Lstat(p)
			if err != nil {
				t.Fatalf("lstat %s: %v", p, err)
			}
			st := fi.Sys().(*syscall.Stat_t)
			if st.Uid != 65534 || st.Gid != 65534 {
				t.Fatalf("%s owner = %d:%d, want 65534:65534", p, st.Uid, st.Gid)
			}
		}
	}
}
