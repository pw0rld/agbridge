package main

import (
	"context"
	"io"
	"path/filepath"
	"testing"

	"github.com/pw0rld/agbridge/internal/cliclient"
	"github.com/pw0rld/agbridge/internal/state"
)

func TestResolveRemotePath(t *testing.T) {
	cwd := "/home/ubuntu"
	cases := []struct{ arg, want string }{
		{"", "/home/ubuntu"},
		{"src", "/home/ubuntu/src"},
		{"src/main.go", "/home/ubuntu/src/main.go"},
		{"./a/./b", "/home/ubuntu/a/b"},
		{"../etc/hosts", "/home/etc/hosts"}, // .. allowed, no fence
		{"/etc/passwd", "/etc/passwd"},      // absolute passthrough
		{"/a/../b", "/b"},
	}
	for _, c := range cases {
		if got := resolveRemotePath(cwd, c.arg); got != c.want {
			t.Errorf("resolveRemotePath(%q,%q)=%q want %q", cwd, c.arg, got, c.want)
		}
	}
}

func TestWorkingDirTargetIsolationAndLegacyMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	st := &state.BridgeState{
		Version: state.CurrentVersion, AgentName: "alice", DefaultTarget: "lab", WorkingDir: "/lab/legacy",
		KnownDaemons: map[string]state.DaemonRef{"lab": {}, "other": {}},
	}
	if err := state.SaveBridge(path, st); err != nil {
		t.Fatal(err)
	}
	g.stateDir = filepath.Dir(path)
	t.Cleanup(func() { g.stateDir = "" })

	lab := cliclient.Options{Target: "lab"}
	other := cliclient.Options{Target: "other"}
	if got, err := resolveArg(context.Background(), lab, "repo"); err != nil || got != "/lab/legacy/repo" {
		t.Fatalf("legacy lab path = %q, %v", got, err)
	}

	cmd := newConfigUseCmd()
	cmd.SetOut(io.Discard)
	if err := cmd.RunE(cmd, []string{"other"}); err != nil {
		t.Fatal(err)
	}
	got, err := state.LoadBridge(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.WorkingDir != "" || got.WorkingDirectory("lab") != "/lab/legacy" || got.WorkingDirectory("other") != "" {
		t.Fatalf("unexpected migration: legacy=%q dirs=%v", got.WorkingDir, got.WorkingDirs)
	}

	if err := setWorkingDir(other, "/other/work"); err != nil {
		t.Fatal(err)
	}
	if p, err := resolveArg(context.Background(), other, "repo"); err != nil || p != "/other/work/repo" {
		t.Fatalf("other resolved path = %q, %v", p, err)
	}
	if p, err := resolveArg(context.Background(), lab, "repo"); err != nil || p != "/lab/legacy/repo" {
		t.Fatalf("lab resolved path after switch = %q, %v", p, err)
	}
}
