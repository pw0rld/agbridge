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

func TestGrepLiveAgainstFixture(t *testing.T) {
	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, "a.txt"), []byte("hello world\nneedle here\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "b.txt"), []byte("another needle line\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "c.txt"), []byte("no match here\n"), 0o644); err != nil {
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
	cmd := newGrepCmd()
	cmd.SetOut(&out)
	cmd.SetContext(env.ctx)
	if err := runGrep(cmd, "needle", tmpDir, "", false, 0, opts); err != nil {
		t.Fatalf("grep: %v", err)
	}
	got := out.String()
	for _, want := range []string{"a.txt", "b.txt", "needle"} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "c.txt") {
		t.Errorf("c.txt should not match:\n%s", got)
	}
}

func TestGrepIgnoreCase(t *testing.T) {
	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, "x.txt"), []byte("needle\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	env := setupPhase4(t, &config.DaemonConfig{
		DefaultWorkingDir: tmpDir,
	})
	opts := env.newCLIOpts()
	prev := g
	g.timeout = 5 * time.Second
	defer func() { g = prev }()

	var out1 bytes.Buffer
	cmd1 := newGrepCmd()
	cmd1.SetOut(&out1)
	cmd1.SetContext(env.ctx)
	if err := runGrep(cmd1, "NEEDLE", tmpDir, "", false, 0, opts); err != nil {
		t.Fatalf("grep case-sensitive: %v", err)
	}
	if strings.Contains(out1.String(), "x.txt") {
		t.Errorf("case-sensitive match should not hit:\n%s", out1.String())
	}

	var out2 bytes.Buffer
	cmd2 := newGrepCmd()
	cmd2.SetOut(&out2)
	cmd2.SetContext(env.ctx)
	if err := runGrep(cmd2, "NEEDLE", tmpDir, "", true, 0, opts); err != nil {
		t.Fatalf("grep ignore-case: %v", err)
	}
	if !strings.Contains(out2.String(), "x.txt") {
		t.Errorf("ignore-case match should hit:\n%s", out2.String())
	}
}

// TestGrepLiteralFlagMatchesRegexMetacharacters verifies F-2: --literal (-F)
// passes Regex=false to Search so unclosed brackets/parens match literally
// instead of failing RE2 compilation, and dots do not act as wildcards.
func TestGrepLiteralFlagMatchesRegexMetacharacters(t *testing.T) {
	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, "lit.txt"), []byte("arr[0] = fn(a.b)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "wild.txt"), []byte("arr[0] = fn(axb)\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	env := setupPhase4(t, &config.DaemonConfig{DefaultWorkingDir: tmpDir})
	opts := env.newCLIOpts()
	prev := g
	g.timeout = 5 * time.Second
	defer func() { g = prev }()

	// Without --literal, invalid regex "fn(a.b" fails with bad_pattern.
	cmdRegex := newGrepCmd()
	cmdRegex.SetOut(&bytes.Buffer{})
	cmdRegex.SetContext(env.ctx)
	if err := runGrep(cmdRegex, "arr[0] = fn(a.b", tmpDir, "", false, 0, opts); err == nil {
		t.Fatal("expected bad_pattern error when searching unclosed '[' / '(' in regex mode")
	}

	// With -F / --literal, "arr[0] = fn(a.b" succeeds and hits ONLY lit.txt (not wild.txt).
	var out bytes.Buffer
	cmdLit := newGrepCmd()
	cmdLit.SetOut(&out)
	cmdLit.SetContext(env.ctx)
	if err := cmdLit.ParseFlags([]string{"-F"}); err != nil {
		t.Fatal(err)
	}
	if err := runGrep(cmdLit, "arr[0] = fn(a.b", tmpDir, "", false, 0, opts); err != nil {
		t.Fatalf("grep -F failed: %v", err)
	}
	if !strings.Contains(out.String(), "lit.txt") {
		t.Fatalf("expected lit.txt match, got:\n%s", out.String())
	}
	if strings.Contains(out.String(), "wild.txt") {
		t.Fatalf("literal dot matched wildcard in wild.txt:\n%s", out.String())
	}
}
