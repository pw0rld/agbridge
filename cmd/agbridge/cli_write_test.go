//go:build !windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/config"
)

func TestWriteLiveAgainstFixture(t *testing.T) {
	tmpDir := t.TempDir()
	dst := filepath.Join(tmpDir, "out.txt")
	body := []byte("hello phase2 write\n")

	env := setupPhase4(t, &config.DaemonConfig{
		DefaultWorkingDir: tmpDir,
	})
	opts := env.newCLIOpts()
	prev := g
	g.timeout = 5 * time.Second
	defer func() { g = prev }()

	var out bytes.Buffer
	cmd := newWriteCmd()
	cmd.SetOut(&out)
	cmd.SetContext(env.ctx)
	if err := runWrite(cmd, dst, body, 0, opts); err != nil {
		t.Fatalf("write: %v", err)
	}

	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Errorf("file content mismatch: got %q want %q", got, body)
	}

	wantSha := sha256.Sum256(body)
	wantSHA := hex.EncodeToString(wantSha[:])
	if !strings.Contains(out.String(), wantSHA) {
		t.Errorf("output missing sha256 %q:\n%s", wantSHA, out.String())
	}
}

func TestWriteEmptyContent(t *testing.T) {
	tmpDir := t.TempDir()
	dst := filepath.Join(tmpDir, "empty.flag")

	env := setupPhase4(t, &config.DaemonConfig{
		DefaultWorkingDir: tmpDir,
	})
	opts := env.newCLIOpts()
	prev := g
	g.timeout = 5 * time.Second
	defer func() { g = prev }()

	var out bytes.Buffer
	cmd := newWriteCmd()
	cmd.SetOut(&out)
	cmd.SetContext(env.ctx)
	if err := runWrite(cmd, dst, []byte{}, 0, opts); err != nil {
		t.Fatalf("write empty: %v", err)
	}

	st, err := os.Stat(dst)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if st.Size() != 0 {
		t.Errorf("size: got %d want 0", st.Size())
	}
}

func TestResolveWriteContentSources(t *testing.T) {
	cmd := newWriteCmd()
	cmd.SetIn(strings.NewReader("from-stdin"))
	got, err := resolveWriteContent(cmd, "inline", true, "")
	if err != nil {
		t.Fatalf("inline: %v", err)
	}
	if string(got) != "inline" {
		t.Errorf("inline: got %q", got)
	}

	cmd2 := newWriteCmd()
	cmd2.SetIn(strings.NewReader("from-stdin"))
	got, err = resolveWriteContent(cmd2, "", true, "")
	if err != nil {
		t.Fatalf("empty content: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("empty content: got %q want []", got)
	}

	tmpDir := t.TempDir()
	srcPath := filepath.Join(tmpDir, "src")
	if err := os.WriteFile(srcPath, []byte("from-file"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd3 := newWriteCmd()
	got, err = resolveWriteContent(cmd3, "", false, srcPath)
	if err != nil {
		t.Fatalf("from-file: %v", err)
	}
	if string(got) != "from-file" {
		t.Errorf("from-file: got %q", got)
	}

	cmd4 := newWriteCmd()
	cmd4.SetIn(strings.NewReader("from-stdin"))
	got, err = resolveWriteContent(cmd4, "", false, "")
	if err != nil {
		t.Fatalf("stdin: %v", err)
	}
	if string(got) != "from-stdin" {
		t.Errorf("stdin: got %q", got)
	}

	cmd5 := newWriteCmd()
	if _, err := resolveWriteContent(cmd5, "a", true, "/tmp/x"); err == nil {
		t.Errorf("expected error when both flags set")
	}
}
