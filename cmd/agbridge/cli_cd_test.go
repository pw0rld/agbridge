//go:build !windows

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/state"
)

func TestPwdBootstrapsFromCaps(t *testing.T) {
	tmpDir := t.TempDir()
	env := setupPhase4(t, &config.DaemonConfig{
		DefaultWorkingDir: tmpDir,
	})
	opts := env.newCLIOpts()
	dir := writeFixtureState(t, env)
	prev := g
	g.timeout = 5 * time.Second
	g.stateDir = dir
	defer func() { g = prev }()

	var out bytes.Buffer
	cmd := newPwdCmd()
	cmd.SetOut(&out)
	cmd.SetContext(env.ctx)
	if err := runPwd(cmd, opts); err != nil {
		t.Fatalf("pwd: %v", err)
	}
	want := tmpDir + "\n"
	if got := out.String(); got != want {
		t.Fatalf("pwd = %q, want %q", got, want)
	}

	st, err := state.LoadBridge(filepath.Join(g.stateDir, "state.json"))
	if err != nil {
		t.Fatalf("LoadBridge: %v", err)
	}
	if got := st.WorkingDirectory(opts.Target); got != tmpDir {
		t.Fatalf("WorkingDirectory = %q, want %q", got, tmpDir)
	}
}

func TestCdValidatesDirAndPersists(t *testing.T) {
	tmpDir := t.TempDir()
	sub := filepath.Join(tmpDir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}

	env := setupPhase4(t, &config.DaemonConfig{
		DefaultWorkingDir: tmpDir,
	})
	opts := env.newCLIOpts()
	dir := writeFixtureState(t, env)
	prev := g
	g.timeout = 5 * time.Second
	g.stateDir = dir
	defer func() { g = prev }()

	cdCmd := newCdCmd()
	cdCmd.SetOut(&bytes.Buffer{})
	cdCmd.SetContext(env.ctx)
	if err := runCd(cdCmd, "sub", opts); err != nil {
		t.Fatalf("cd sub: %v", err)
	}

	var out bytes.Buffer
	pwdCmd := newPwdCmd()
	pwdCmd.SetOut(&out)
	pwdCmd.SetContext(env.ctx)
	if err := runPwd(pwdCmd, opts); err != nil {
		t.Fatalf("pwd: %v", err)
	}
	want := sub + "\n"
	if got := out.String(); got != want {
		t.Fatalf("pwd after cd = %q, want %q", got, want)
	}
}

func TestCdRejectsMissingDir(t *testing.T) {
	tmpDir := t.TempDir()
	env := setupPhase4(t, &config.DaemonConfig{
		DefaultWorkingDir: tmpDir,
	})
	opts := env.newCLIOpts()
	dir := writeFixtureState(t, env)
	prev := g
	g.timeout = 5 * time.Second
	g.stateDir = dir
	defer func() { g = prev }()

	cmd := newCdCmd()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetContext(env.ctx)
	if err := runCd(cmd, "does-not-exist", opts); err == nil {
		t.Fatal("cd to missing dir should error")
	}
}

// TestCdAllowsSymlinkToDirectory verifies F-5: `agbridge cd` passes
// FollowSymlinks=true to Stat so changing into a symlinked directory succeeds,
// while a symlink to a regular file is still rejected as not_a_directory.
func TestCdAllowsSymlinkToDirectory(t *testing.T) {
	tmpDir := t.TempDir()
	realDir := filepath.Join(tmpDir, "real-dir")
	if err := os.Mkdir(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(tmpDir, "dir-link")
	if err := os.Symlink(realDir, dirLink); err != nil {
		t.Fatal(err)
	}
	realFile := filepath.Join(tmpDir, "file.txt")
	if err := os.WriteFile(realFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileLink := filepath.Join(tmpDir, "file-link")
	if err := os.Symlink(realFile, fileLink); err != nil {
		t.Fatal(err)
	}

	env := setupPhase4(t, &config.DaemonConfig{DefaultWorkingDir: tmpDir})
	opts := env.newCLIOpts()
	dir := writeFixtureState(t, env)
	prev := g
	g.timeout = 5 * time.Second
	g.stateDir = dir
	defer func() { g = prev }()

	cdCmd := newCdCmd()
	cdCmd.SetOut(&bytes.Buffer{})
	cdCmd.SetContext(env.ctx)
	if err := runCd(cdCmd, "dir-link", opts); err != nil {
		t.Fatalf("cd into symlinked directory failed: %v", err)
	}

	cdFileCmd := newCdCmd()
	cdFileCmd.SetOut(&bytes.Buffer{})
	cdFileCmd.SetContext(env.ctx)
	if err := runCd(cdFileCmd, fileLink, opts); err == nil {
		t.Fatal("cd into symlink pointing to regular file should fail")
	}
}
