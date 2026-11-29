//go:build !windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/cliclient"
	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/errcode"
)

func TestGetLiveAgainstFixture(t *testing.T) {
	srcDir := t.TempDir()
	dstDir := t.TempDir()
	srcPath := filepath.Join(srcDir, "src.bin")
	dstPath := filepath.Join(dstDir, "dst.bin")
	body := []byte("hello phase2 get\n")
	if err := os.WriteFile(srcPath, body, 0o644); err != nil {
		t.Fatal(err)
	}

	env := setupPhase4(t, &config.DaemonConfig{
		DefaultWorkingDir: srcDir,
	})
	opts := env.newCLIOpts()
	prev := g
	g.timeout = 5 * time.Second
	defer func() { g = prev }()

	var out bytes.Buffer
	cmd := newGetCmd()
	cmd.SetOut(&out)
	cmd.SetContext(env.ctx)
	if err := runGet(cmd, srcPath, dstPath, opts); err != nil {
		t.Fatalf("get: %v", err)
	}

	got, err := os.ReadFile(dstPath)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Errorf("dst mismatch: got %q want %q", got, body)
	}
	want := sha256.Sum256(body)
	wantSHA := hex.EncodeToString(want[:])
	if !strings.Contains(out.String(), wantSHA) {
		t.Errorf("output missing sha256 %q:\n%s", wantSHA, out.String())
	}
}

// TestGetLocalDirPrecheckBeforeNetwork verifies U-7: when <local> is an
// existing directory, `get` returns typed error `is_a_directory` immediately
// without even dialing the gateway.
func TestGetLocalDirPrecheckBeforeNetwork(t *testing.T) {
	prev := g
	g.timeout = 2 * time.Second
	defer func() { g = prev }()

	localDir := t.TempDir()
	cmd := newGetCmd()
	cmd.SetContext(t.Context())
	// Unreachable gateway URL proves we never dial the network.
	err := runGet(cmd, "/remote/file.bin", localDir, cliclient.Options{
		GatewayURL: "wss://127.0.0.1:1/",
		Target:     "lab01",
	})
	var remote errcode.Error
	if !errors.As(err, &remote) || remote.Code != "is_a_directory" {
		t.Fatalf("got err=%v, want typed is_a_directory", err)
	}
}

// TestGetProgressWritesToStderrWithoutPollutingJSON verifies A-3.
func TestGetProgressWritesToStderrWithoutPollutingJSON(t *testing.T) {
	srcDir := t.TempDir()
	dstDir := t.TempDir()
	srcPath := filepath.Join(srcDir, "payload.bin")
	dstPath := filepath.Join(dstDir, "payload.bin")
	body := bytes.Repeat([]byte("abc123"), 4096)
	if err := os.WriteFile(srcPath, body, 0o600); err != nil {
		t.Fatal(err)
	}

	env := setupPhase4(t, &config.DaemonConfig{DefaultWorkingDir: srcDir})
	opts := env.newCLIOpts()
	prev := g
	g.timeout = 5 * time.Second
	g.json = true
	defer func() { g = prev }()

	var stdout, stderr bytes.Buffer
	cmd := newGetCmd()
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetContext(env.ctx)
	if err := cmd.Flags().Set("progress", "true"); err != nil {
		t.Fatal(err)
	}
	if err := runGet(cmd, srcPath, dstPath, opts); err != nil {
		t.Fatalf("get --progress --json: %v", err)
	}
	if !strings.Contains(stderr.String(), "download:") {
		t.Fatalf("expected progress line on stderr, got: %q", stderr.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("stdout JSON polluted by progress: %v (%q)", err, stdout.String())
	}
	if parsed["_schema"] != float64(1) {
		t.Fatalf("missing _schema=1: %+v", parsed)
	}
}
