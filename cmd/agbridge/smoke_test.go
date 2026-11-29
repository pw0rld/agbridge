//go:build !windows

package main

import (
	"context"
	"crypto/tls"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/pw0rld/agbridge/internal/audit"
	"github.com/pw0rld/agbridge/internal/auth"
	"github.com/pw0rld/agbridge/internal/cliclient"
	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/daemon"
	"github.com/pw0rld/agbridge/internal/gateway"
	"github.com/pw0rld/agbridge/internal/transport/testcerts"
)

// phase4Env is the shared gateway+daemon harness for in-process CLI
// integration tests. setupPhase4 wires up the gateway and an in-process
// daemon session; per-test bridge dials happen inside cliclient.
type phase4Env struct {
	ctx        context.Context
	gatewayURL string
	cliCfg     *tls.Config
}

// newCLIOpts builds a cliclient.Options pointing at this fixture's
// gateway. E2E is disabled (matches setupPhase4); TLS uses the testcert
// via direct TLSConfig injection.
func (e *phase4Env) newCLIOpts() cliclient.Options {
	return cliclient.Options{
		GatewayURL: e.gatewayURL,
		AgentName:  "claude-laptop",
		APIKey:     "api-key-1",
		Target:     "lab01",
		E2EMode:    "disabled",
		TLSConfig:  e.cliCfg,
	}
}

func setupPhase4(t *testing.T, dcfg *config.DaemonConfig) *phase4Env {
	t.Helper()
	srvCfg, cliCfg := testcerts.MustGenerate(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	aud, err := audit.Open(auditPath)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	t.Cleanup(func() { aud.Close() })

	cfg := &config.GatewayConfig{
		Listen:    "127.0.0.1:0",
		AuditPath: auditPath,
		Agents: []config.AgentEntry{{
			Name:           "claude-laptop",
			APIKeyHash:     "sha256:" + auth.SHA256Hex([]byte("api-key-1")),
			AllowedDaemons: []string{"lab01"},
		}},
		Daemons: []config.DaemonEntry{{
			Name:      "lab01",
			TokenHash: "sha256:" + auth.SHA256Hex([]byte("daemon-tok-1")),
		}},
	}
	inst, err := gateway.Run(ctx, srvCfg, cfg, aud)
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	u := (&url.URL{Scheme: "wss", Host: inst.Addr.String(), Path: "/"}).String()

	cfgCopy := *dcfg
	cfgCopy.GatewayURL = u
	cfgCopy.DaemonName = "lab01"
	cfgCopy.RegistrationToken = "daemon-tok-1"
	dconn, lifecycle, err := daemon.DialAndHandshake(ctx, &cfgCopy, cliCfg)
	if err != nil {
		t.Fatalf("daemon handshake: %v", err)
	}
	if !lifecycle {
		t.Fatal("daemon lifecycle negotiation failed")
	}
	t.Cleanup(func() { dconn.Close() })
	go daemon.RunSessionWithOptions(ctx, dconn, &cfgCopy, daemon.SessionOptions{
		Lifecycle: lifecycle,
		Version:   agbridgeVersion,
	})

	return &phase4Env{ctx: ctx, gatewayURL: u, cliCfg: cliCfg}
}

func setupGatewayOnlyForStatusTest(t *testing.T) *phase4Env {
	t.Helper()
	srvCfg, cliCfg := testcerts.MustGenerate(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	aud, err := audit.Open(auditPath)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	t.Cleanup(func() { aud.Close() })

	cfg := &config.GatewayConfig{
		Listen:    "127.0.0.1:0",
		AuditPath: auditPath,
		Agents: []config.AgentEntry{{
			Name:           "claude-laptop",
			APIKeyHash:     "sha256:" + auth.SHA256Hex([]byte("api-key-1")),
			AllowedDaemons: []string{"lab01"},
		}},
		Daemons: []config.DaemonEntry{{
			Name:      "lab01",
			TokenHash: "sha256:" + auth.SHA256Hex([]byte("daemon-tok-1")),
		}},
	}
	inst, err := gateway.Run(ctx, srvCfg, cfg, aud)
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	u := (&url.URL{Scheme: "wss", Host: inst.Addr.String(), Path: "/"}).String()
	return &phase4Env{ctx: ctx, gatewayURL: u, cliCfg: cliCfg}
}
