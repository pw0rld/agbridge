//go:build !windows

package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/cliclient"
	"github.com/pw0rld/agbridge/internal/config"
)

// TestCLIInvokeExecAgainstFixture proves cliclient.Invoke -> dial -> Hello ->
// Client.Exec works end-to-end against the in-process gateway+daemon fixture.
func TestCLIInvokeExecAgainstFixture(t *testing.T) {
	tmpDir := t.TempDir()
	env := setupPhase4(t, &config.DaemonConfig{
		ExecEnabled:  true,
		EnvAllowlist: []string{"PATH"},
	})
	opts := env.newCLIOpts()

	ctx, cancel := context.WithTimeout(env.ctx, 5*time.Second)
	defer cancel()
	res, err := cliclient.Invoke(ctx, opts, func(ctx context.Context, c *cliclient.Client) (cliclient.ExecResult, error) {
		return c.Exec(ctx, cliclient.ExecRequest{
			Cmd:       "/bin/echo",
			Args:      []string{"ok"},
			Cwd:       tmpDir,
			TimeoutMs: 5000,
		})
	})
	if err != nil {
		t.Fatalf("invoke: %v", err)
	}
	if !strings.Contains(string(res.Stdout), "ok") {
		t.Fatalf("unexpected stdout: %q", string(res.Stdout))
	}
}
