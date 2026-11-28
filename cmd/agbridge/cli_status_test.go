//go:build !windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/cliclient"
	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/errcode"
)

func TestStatusOK(t *testing.T) {
	env := setupPhase4(t, &config.DaemonConfig{})
	opts := env.newCLIOpts()
	prev := g
	g.timeout = 5 * time.Second
	defer func() { g = prev }()

	var out bytes.Buffer
	cmd := newStatusCmd()
	cmd.SetOut(&out)
	cmd.SetContext(env.ctx)
	if err := runStatus(cmd, opts); err != nil {
		t.Fatalf("status: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "connection:  ok") {
		t.Errorf("output missing 'connection:  ok':\n%s", got)
	}
	if !strings.Contains(got, "target:      lab01") {
		t.Errorf("output missing target line:\n%s", got)
	}
}

// TestStatusSucceedsWhileExecHoldsDaemonLeaseAndFailsCleanlyOffline verifies S-15:
// while another `agbridge exec` holds the exclusive daemon lease (`busy=true`),
// `agbridge status` exits 0 with `"connection": "ok"`, `"busy": true`, and
// `"last_pong_age_ms"` (and `busy=true` in human output) without contending on
// `proxy.acquire` or failing with `daemon_busy`. And when targeting an offline
// daemon, it fails cleanly with `daemon_offline`.
func TestStatusSucceedsWhileExecHoldsDaemonLeaseAndFailsCleanlyOffline(t *testing.T) {
	tmpDir := t.TempDir()
	env := setupPhase4(t, &config.DaemonConfig{
		ExecEnabled:       true,
		EnvAllowlist:      []string{"PATH"},
		DefaultWorkingDir: tmpDir,
	})
	opts := env.newCLIOpts()
	prev := g
	defer func() { g = prev }()

	// Launch a real cliclient.Invoke Exec call that holds the exclusive daemon
	// lease for ~1s without reading package-global CLI flags `g` concurrently.
	execDone := make(chan error, 1)
	go func() {
		execCtx, cancel := context.WithTimeout(env.ctx, 5*time.Second)
		defer cancel()
		_, err := cliclient.Invoke(execCtx, opts, func(ctx context.Context, c *cliclient.Client) (cliclient.ExecResult, error) {
			return c.Exec(ctx, cliclient.ExecRequest{
				Cmd:       "/bin/sh",
				Args:      []string{"-c", "sleep 1"},
				Cwd:       tmpDir,
				TimeoutMs: 5000,
			})
		})
		execDone <- err
	}()

	// Wait briefly until the daemon lease is busy.
	deadline := time.Now().Add(2 * time.Second)
	var sawBusyJSON bool
	for time.Now().Before(deadline) {
		g.timeout = 3 * time.Second
		g.json = true
		var jOut bytes.Buffer
		stCmd := newStatusCmd()
		stCmd.SetOut(&jOut)
		stCmd.SetContext(env.ctx)
		if err := runStatus(stCmd, opts); err != nil {
			t.Fatalf("status failed while exec running: %v", err)
		}
		var parsed map[string]any
		if err := json.Unmarshal(jOut.Bytes(), &parsed); err != nil {
			t.Fatal(err)
		}
		if parsed["connection"] != "ok" {
			t.Fatalf("connection = %v, want ok", parsed["connection"])
		}
		if _, ok := parsed["last_pong_age_ms"]; !ok {
			t.Fatalf("missing last_pong_age_ms: %+v", parsed)
		}
		if parsed["busy"] == true {
			sawBusyJSON = true
			// Also check human mode while busy!
			g.json = false
			var hOut bytes.Buffer
			hCmd := newStatusCmd()
			hCmd.SetOut(&hOut)
			hCmd.SetContext(env.ctx)
			if err := runStatus(hCmd, opts); err != nil {
				t.Fatalf("human status failed while busy: %v", err)
			}
			if !strings.Contains(hOut.String(), "busy=true") {
				t.Fatalf("human status missing busy=true while busy:\n%s", hOut.String())
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !sawBusyJSON {
		t.Fatal("never observed busy=true during concurrent exec")
	}
	if err := <-execDone; err != nil {
		t.Fatalf("background exec failed: %v", err)
	}

	// Verify offline daemon fails cleanly with daemon_offline.
	// Allow offline2 in gateway creds so authz passes and hits offline status.
	offlineEnv := setupPhase4(t, &config.DaemonConfig{})
	// Disconnect the daemon by cancelling a separate daemon? Simpler: add an allowed but unregistered target on the live Creds!
	_ = offlineEnv
	// Or test offline directly via StatusProbe-backed runStatus when daemon closes:
	// Let's create a fresh gateway with no daemon connected!
	srvEnv := setupGatewayOnlyForStatusTest(t)
	g.json = false
	g.timeout = 2 * time.Second
	offCmd := newStatusCmd()
	offCmd.SetOut(&bytes.Buffer{})
	offCmd.SetContext(srvEnv.ctx)
	err := runStatus(offCmd, srvEnv.newCLIOpts())
	var remote errcode.Error
	if !errors.As(err, &remote) || remote.Code != "daemon_offline" {
		t.Fatalf("offline status err = %v, want daemon_offline", err)
	}
}
