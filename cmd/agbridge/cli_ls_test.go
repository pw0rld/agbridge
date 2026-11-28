//go:build !windows

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/config"
)

func TestLsLiveAgainstFixture(t *testing.T) {
	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, "a.txt"), []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "b.log"), []byte("yo"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tmpDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}

	env := setupPhase4(t, &config.DaemonConfig{
		DefaultWorkingDir: tmpDir,
	})
	opts := env.newCLIOpts()
	prev := g
	g.timeout = 5 * time.Second
	defer func() { g = prev }()

	var out bytes.Buffer
	cmd := newLsCmd()
	cmd.SetOut(&out)
	cmd.SetContext(env.ctx)
	if err := runLs(cmd, tmpDir, false, 0, opts); err != nil {
		t.Fatalf("ls: %v", err)
	}
	got := out.String()
	for _, want := range []string{"a.txt", "b.log", "sub"} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q:\n%s", want, got)
		}
	}
}

func TestLsRecursive(t *testing.T) {
	tmpDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmpDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "sub", "deep.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	env := setupPhase4(t, &config.DaemonConfig{
		DefaultWorkingDir: tmpDir,
	})
	opts := env.newCLIOpts()
	prev := g
	g.timeout = 5 * time.Second
	defer func() { g = prev }()

	var out bytes.Buffer
	cmd := newLsCmd()
	cmd.SetOut(&out)
	cmd.SetContext(env.ctx)
	if err := runLs(cmd, tmpDir, true, 0, opts); err != nil {
		t.Fatalf("ls -R: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "deep.txt") {
		t.Errorf("expected to visit subdir and see deep.txt, got:\n%s", got)
	}
}

func TestLsResolvesRelativeToCwd(t *testing.T) {
	tmpDir := t.TempDir()
	sub := filepath.Join(tmpDir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "f.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	env := setupPhase4(t, &config.DaemonConfig{
		DefaultWorkingDir: tmpDir,
	})
	dir := writeFixtureState(t, env)
	prev := g
	g.stateDir = dir
	g.timeout = 5 * time.Second
	defer func() { g = prev }()
	opts := env.newCLIOpts()

	var out bytes.Buffer
	cmd := newLsCmd()
	cmd.SetOut(&out)
	cmd.SetContext(env.ctx)
	if err := runLs(cmd, "sub", false, 0, opts); err != nil {
		t.Fatalf("ls sub: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "f.txt") {
		t.Errorf("output missing %q:\n%s", "f.txt", got)
	}
}
