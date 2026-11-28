// Package daemon implements the agent-side outbound relay runner, bridge
// lease lifecycle state machine, Noise IK responder verification, and tool
// frame dispatch.
package daemon

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/pw0rld/agbridge/internal/auth"
	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/dialer"
	"github.com/pw0rld/agbridge/internal/handshake"
	"github.com/pw0rld/agbridge/internal/proto"
	"github.com/pw0rld/agbridge/internal/state"
	"github.com/pw0rld/agbridge/internal/tools"
	"github.com/pw0rld/agbridge/internal/transport"
	"github.com/pw0rld/agbridge/internal/transport/wss"
)

// MaxFileBytes caps tools.ReadFile, WriteFile, and EditFile output on the
// daemon side. Kept as a package variable so integration tests can override
// it when exercising bridge-side size caps. Do not mutate at runtime in
// production.
var MaxFileBytes int64 = 10 << 20

const (
	// DefaultBgGCInterval is how often the daemon-lifetime BgRegistry sweeps
	// finished background processes.
	DefaultBgGCInterval = 1 * time.Minute

	// DefaultBgGCTTL is how long finished background processes remain queryable
	// before GC eviction in the daemon runner.
	DefaultBgGCTTL = 10 * time.Minute

	handshakeTimeout = 10 * time.Second
)

// DialFunc dials the gateway and completes the daemon Hello handshake,
// returning the authenticated WebSocket connection and whether v1 session
// lifecycle frames were negotiated.
type DialFunc func(ctx context.Context, cfg *config.DaemonConfig, tlsCfg *tls.Config) (*wss.Conn, bool, error)

// Options configures a daemon Runner. Zero values select production defaults.
type Options struct {
	// Version is reported in CapabilitiesResponses (e.g. "v0.0.4").
	Version string

	// Stderr receives operational status messages and default logger output.
	// Defaults to os.Stderr.
	Stderr io.Writer

	// Logger receives structured operational/security warnings. Defaults to a
	// slog text logger writing to Stderr.
	Logger *slog.Logger

	// TLSConfig overrides auth.RuntimeTLSConfig when non-nil (primarily for tests).
	TLSConfig *tls.Config

	// BgRegistry overrides the daemon-lifetime background process registry.
	// Regardless of whether it is supplied or auto-created, Run starts GCLoop
	// and calls KillAll when Run exits.
	BgRegistry *tools.BgRegistry

	// BgGCInterval overrides DefaultBgGCInterval (1m) when > 0.
	BgGCInterval time.Duration

	// BgGCTTL overrides DefaultBgGCTTL (10m) when > 0.
	BgGCTTL time.Duration

	// Dial overrides DialAndHandshake when non-nil (for tests).
	Dial DialFunc

	// DialerOptions overrides backoff settings on reconnect loops (for tests).
	DialerOptions dialer.Options

	// StreamOptions configures port_forward target host policy (loopback-only by default).
	StreamOptions tools.StreamOptions
}

// LoadConfig loads DaemonConfig with explicit precedence:
//  1. Explicit stateDir (<stateDir>/state.json)
//  2. Explicit legacy YAML cfgPath
//  3. Fallback defaultStateDir (<defaultStateDir>/state.json)
func LoadConfig(cfgPath, stateDir, defaultStateDir string) (*config.DaemonConfig, error) {
	if stateDir != "" {
		return loadConfigFromStateDir(stateDir)
	}
	if cfgPath != "" {
		return config.LoadDaemon(cfgPath)
	}
	if defaultStateDir != "" {
		return loadConfigFromStateDir(defaultStateDir)
	}
	return nil, fmt.Errorf("daemon: state directory or --config is required")
}

func loadConfigFromStateDir(dir string) (*config.DaemonConfig, error) {
	statePath := filepath.Join(dir, "state.json")
	st, err := state.LoadDaemon(statePath)
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", statePath, err)
	}
	if err := st.Validate(); err != nil {
		return nil, err
	}
	return ConfigFromState(st), nil
}

// ConfigFromState translates a validated state.DaemonState into runtime config.
func ConfigFromState(s *state.DaemonState) *config.DaemonConfig {
	return &config.DaemonConfig{
		GatewayURL:           s.Gateway.URL,
		DaemonName:           s.DaemonName,
		RegistrationToken:    s.APIKey,
		CertPin:              s.Gateway.CertPin,
		GatewayTLSMode:       s.Gateway.TLSMode,
		ExecEnabled:          s.ExecEnabled,
		EnvAllowlist:         append([]string(nil), s.EnvAllowlist...),
		ForbiddenPorts:       append([]int(nil), s.ForbiddenPorts...),
		E2EMode:              s.E2EMode,
		NoiseStaticKeyPath:   s.NoiseStaticKeyPath,
		AllowedBridgePubkeys: append([]string(nil), s.AllowedBridgePubkeys...),
		DefaultWorkingDir:    s.DefaultWorkingDir,
	}
}

// EffectiveDefaultWorkingDir resolves the daemon's advertised working directory:
// configured value if set, else the daemon user's home directory, else "/".
func EffectiveDefaultWorkingDir(cfg *config.DaemonConfig) string {
	if cfg != nil && cfg.DefaultWorkingDir != "" {
		return cfg.DefaultWorkingDir
	}
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return h
	}
	return "/"
}

// WarnInsecureConfig emits a structured [SECURITY WARNING] when command
// execution is enabled without mandatory end-to-end Noise encryption (S-2).
func WarnInsecureConfig(cfg *config.DaemonConfig, logger *slog.Logger) {
	if cfg == nil || !cfg.ExecEnabled || cfg.E2EMode == "required" {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	logger.Warn(
		"[SECURITY WARNING] daemon running with exec_enabled=true and e2e_mode != required; a compromised gateway could execute arbitrary commands",
		"daemon", cfg.DaemonName,
		"exec_enabled", cfg.ExecEnabled,
		"e2e_mode", cfg.E2EMode,
	)
}

// DialAndHandshake dials the gateway and runs the daemon-side Hello handshake.
// On any failure the underlying connection is closed before returning.
func DialAndHandshake(ctx context.Context, cfg *config.DaemonConfig, tlsCfg *tls.Config) (*wss.Conn, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	conn, err := wss.Dial(ctx, cfg.GatewayURL, transport.Credentials{}, tlsCfg)
	if err != nil {
		return nil, false, err
	}
	hello := handshake.Hello{
		Role:             "daemon",
		Name:             cfg.DaemonName,
		Secret:           cfg.RegistrationToken,
		SessionLifecycle: true,
	}
	helloPayload, err := hello.Encode()
	if err != nil {
		_ = conn.Close()
		return nil, false, err
	}
	if err := conn.Send(ctx, proto.Frame{Type: proto.FrameTypeHello, Payload: helloPayload}); err != nil {
		_ = conn.Close()
		return nil, false, err
	}
	ack, err := conn.Recv(ctx)
	if err != nil {
		_ = conn.Close()
		return nil, false, err
	}
	if ack.Type != proto.FrameTypeHelloAck {
		_ = conn.Close()
		return nil, false, fmt.Errorf("handshake nack: %v %s", ack.Type, ack.Payload)
	}
	return conn, string(ack.Payload) == handshake.SessionLifecycleV1, nil
}

// Run executes the persistent daemon reconnect loop until ctx is cancelled.
// Background processes in BgRegistry survive WebSocket reconnects within the
// daemon lifetime, are periodically swept by GCLoop, and are terminated via
// KillAll when Run returns.
func Run(ctx context.Context, cfg *config.DaemonConfig, opts Options) error {
	if cfg == nil {
		return fmt.Errorf("daemon: nil config")
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(stderr, nil))
	}

	tlsCfg := opts.TLSConfig
	if tlsCfg == nil {
		var err error
		tlsCfg, err = auth.RuntimeTLSConfig(cfg.GatewayTLSMode, cfg.CertPin)
		if err != nil {
			return err
		}
	}

	deps, err := LoadE2EDeps(cfg)
	if err != nil {
		return err
	}

	WarnInsecureConfig(cfg, logger)

	bgReg := opts.BgRegistry
	if bgReg == nil {
		bgReg = tools.NewBgRegistry()
	}
	defer bgReg.KillAll()

	gcInterval := opts.BgGCInterval
	if gcInterval <= 0 {
		gcInterval = DefaultBgGCInterval
	}
	gcTTL := opts.BgGCTTL
	if gcTTL <= 0 {
		gcTTL = DefaultBgGCTTL
	}
	go bgReg.GCLoop(ctx, gcInterval, gcTTL)

	dialFn := opts.Dial
	if dialFn == nil {
		dialFn = DialAndHandshake
	}
	dialOpts := opts.DialerOptions
	if dialOpts.OnRetry == nil {
		dialOpts.OnRetry = func(attempt int, err error, backoff time.Duration) {
			fmt.Fprintf(stderr, "daemon: dial attempt %d failed (%v), retrying in %s\n",
				attempt+1, err, backoff.Round(time.Millisecond))
		}
	}

	for {
		if ctx.Err() != nil {
			return nil
		}
		var (
			conn      *wss.Conn
			lifecycle bool
		)
		if err := dialer.Loop(ctx, func(c context.Context) error {
			cc, negotiated, derr := dialFn(c, cfg, tlsCfg)
			if derr != nil {
				return derr
			}
			conn, lifecycle = cc, negotiated
			return nil
		}, dialOpts); err != nil {
			return nil
		}
		fmt.Fprintln(stderr, "daemon: handshake ok, awaiting Route frames")
		RunSessionWithOptions(ctx, conn, cfg, SessionOptions{
			E2E:           deps,
			Lifecycle:     lifecycle,
			BgRegistry:    bgReg,
			Version:       opts.Version,
			StreamOptions: opts.StreamOptions,
			Stderr:        stderr,
		})
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil
		}
		fmt.Fprintln(stderr, "daemon: connection lost, reconnecting…")
	}
}
