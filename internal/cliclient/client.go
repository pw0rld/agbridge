// Package cliclient implements the one-shot bridge connection used by
// the agbridge CLI subcommands. Each Invoke() call dials the gateway,
// completes the Hello handshake (and optional Noise IK), invokes a typed
// client operation, and tears the connection down.
package cliclient

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/pw0rld/agbridge/internal/auth"
	"github.com/pw0rld/agbridge/internal/capabilities"
	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/e2e"
	"github.com/pw0rld/agbridge/internal/errcode"
	"github.com/pw0rld/agbridge/internal/handshake"
	"github.com/pw0rld/agbridge/internal/proto"
	"github.com/pw0rld/agbridge/internal/transport"
	"github.com/pw0rld/agbridge/internal/transport/wss"
)

// Options carries the per-invocation bridge config + target.
// Built from on-disk state.json + global flags by the cmd/agbridge layer.
type Options struct {
	GatewayURL          string
	AgentName           string
	APIKey              string
	CertPin             string
	GatewayTLSMode      string
	E2EMode             string
	BridgeStaticKeyPath string
	// DaemonPubkey is the target daemon's X25519 public key, base64-
	// encoded. Decoded at the Noise IK call site via e2e.PubFromBase64.
	DaemonPubkey string
	Target       string
	// TLSConfig optionally overrides the TLS config used to dial the
	// gateway. When nil (production default), dial builds the config
	// from GatewayTLSMode + CertPin via auth.RuntimeTLSConfig.
	TLSConfig *tls.Config
}

// OptionsFromBridgeConfig translates a BridgeConfig to Options.
func OptionsFromBridgeConfig(cfg *config.BridgeConfig) Options {
	return Options{
		GatewayURL:          cfg.GatewayURL,
		AgentName:           cfg.AgentName,
		APIKey:              cfg.APIKey,
		CertPin:             cfg.CertPin,
		GatewayTLSMode:      cfg.GatewayTLSMode,
		E2EMode:             cfg.E2EMode,
		BridgeStaticKeyPath: cfg.BridgeStaticKeyPath,
		DaemonPubkey:        cfg.DaemonPubkey,
		Target:              cfg.TargetDaemon,
	}
}

// AdmissionError means the connection failed before Invoke called fn.
// No tool request could have reached the daemon.
type AdmissionError struct{ Cause error }

func (e AdmissionError) Error() string { return "connect: " + e.Cause.Error() }
func (e AdmissionError) Unwrap() error { return e.Cause }

// StatusResult reports the target daemon's online/busy state returned by a
// read-only StatusProbe handshake.
type StatusResult struct {
	Online        bool
	Busy          bool
	LastPongAgeMs int64
}

// StatusProbe performs a single read-only Hello{StatusOnly: true} check
// against the gateway without acquiring an exclusive daemon lease or
// triggering admission retries.
func StatusProbe(ctx context.Context, opts Options) (StatusResult, error) {
	tlsCfg, err := resolveTLSConfig(opts)
	if err != nil {
		return StatusResult{}, AdmissionError{Cause: err}
	}
	conn, err := wss.Dial(ctx, opts.GatewayURL, transport.Credentials{}, tlsCfg)
	if err != nil {
		return StatusResult{}, AdmissionError{Cause: fmt.Errorf("wss dial: %w", err)}
	}
	defer conn.Close()

	helloBytes, err := handshake.Hello{
		Role:         "bridge",
		Name:         opts.AgentName,
		Secret:       opts.APIKey,
		TargetDaemon: opts.Target,
		StatusOnly:   true,
	}.Encode()
	if err != nil {
		return StatusResult{}, AdmissionError{Cause: errcode.New("bad_config", "encode hello: "+err.Error())}
	}
	if err := conn.Send(ctx, proto.Frame{Type: proto.FrameTypeHello, Payload: helloBytes}); err != nil {
		return StatusResult{}, AdmissionError{Cause: fmt.Errorf("send hello: %w", err)}
	}
	ack, err := conn.Recv(ctx)
	if err != nil {
		return StatusResult{}, AdmissionError{Cause: fmt.Errorf("recv hello ack: %w", err)}
	}
	if ack.Type == proto.FrameTypeError {
		return StatusResult{}, AdmissionError{Cause: frameError(ack)}
	}
	if ack.Type != proto.FrameTypeHelloAck {
		return StatusResult{}, AdmissionError{
			Cause: errcode.New("protocol_error", fmt.Sprintf("unexpected ack type: %v", ack.Type)),
		}
	}

	// Legacy gateways that do not populate HelloAck.Payload only send HelloAck
	// when the target daemon is online and admitted.
	if len(ack.Payload) == 0 {
		return StatusResult{Online: true, Busy: false, LastPongAgeMs: -1}, nil
	}
	var info handshake.StatusInfo
	if err := json.Unmarshal(ack.Payload, &info); err != nil {
		return StatusResult{}, AdmissionError{
			Cause: errcode.New("protocol_error", "decode status ack: "+err.Error()),
		}
	}
	res := StatusResult{
		Online:        info.Online,
		Busy:          info.Busy,
		LastPongAgeMs: info.LastPongAgeMs,
	}
	if !info.Online {
		return res, AdmissionError{
			Cause: errcode.New("daemon_offline", fmt.Sprintf("daemon %q is offline", opts.Target)),
		}
	}
	return res, nil
}

// Invoke dials the gateway, completes the Hello handshake (and Noise IK if
// E2E is enabled), calls fn with a ready-to-use Client, then closes the
// connection and returns fn's typed result.
func Invoke[T any](ctx context.Context, opts Options, fn func(ctx context.Context, c *Client) (T, error)) (T, error) {
	var zero T
	c, err := dialForCall(ctx, opts)
	if err != nil {
		return zero, AdmissionError{Cause: err}
	}
	defer c.Close()
	return fn(ctx, c)
}

// Consecutive CLI calls can briefly overlap while the gateway retires the
// previous session. Retry admission only, before handing any request to fn.
func dialForCall(ctx context.Context, opts Options) (*Client, error) {
	const retryWindow = 300 * time.Millisecond
	const retryInterval = 50 * time.Millisecond
	c, err := dial(ctx, opts)
	until := time.Now().Add(retryWindow)
	for err != nil {
		var remote errcode.Error
		if !errors.As(err, &remote) || (remote.Code != "daemon_busy" && remote.Code != "daemon_offline") ||
			time.Until(until) < retryInterval {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(retryInterval):
		}
		// Connection admission has its own short budget. Do not replace a
		// definitive busy/offline response with a deadline from this retry.
		retryCtx, cancel := context.WithDeadline(ctx, until)
		next, nextErr := dialWithReaderContext(retryCtx, ctx, opts)
		expired := retryCtx.Err() == context.DeadlineExceeded
		cancel()
		if nextErr == nil {
			return next, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(nextErr, context.DeadlineExceeded) || expired {
			return nil, err
		}
		c, err = next, nextErr
	}
	return c, err
}

// Client wraps a live, handshook bridge connection and exposes strongly
// typed remote operations backed by its Router.
type Client struct {
	conn      *wss.Conn
	opts      Options
	router    *Router
	cancel    context.CancelFunc
	session   *e2e.Session // nil when E2EMode == "disabled"
	sessionID [8]byte
	closeOnce sync.Once
	closeErr  error
}

// Router returns the underlying Router for low-level callers or tests.
func (c *Client) Router() *Router { return c.router }

// Exec runs a command on the target daemon and streams its stdout/stderr.
func (c *Client) Exec(ctx context.Context, req ExecRequest) (ExecResult, error) {
	return c.router.Exec(ctx, req)
}

// ReadFile reads a file from the target daemon into memory (up to 10 MiB).
func (c *Client) ReadFile(ctx context.Context, req ReadFileRequest) (ReadFileResult, error) {
	return c.router.ReadFile(ctx, req)
}

// WriteFile atomically writes a file on the target daemon (up to 10 MiB).
func (c *Client) WriteFile(ctx context.Context, req WriteFileRequest) (WriteFileResult, error) {
	return c.router.WriteFile(ctx, req)
}

// EditFile performs an atomic literal string replacement on the target daemon.
func (c *Client) EditFile(ctx context.Context, req EditFileRequest) (EditFileResult, error) {
	return c.router.EditFile(ctx, req)
}

// Stat returns metadata for a single path on the target daemon.
func (c *Client) Stat(ctx context.Context, req StatRequest) (StatResult, error) {
	return c.router.Stat(ctx, req)
}

// ListDir returns the immediate children of a directory on the target daemon.
func (c *Client) ListDir(ctx context.Context, req ListDirRequest) (ListDirResult, error) {
	return c.router.ListDir(ctx, req)
}

// Search searches file contents on the target daemon.
func (c *Client) Search(ctx context.Context, req SearchRequest) (SearchResult, error) {
	return c.router.Search(ctx, req)
}

// Capabilities fetches the target daemon's runtime policy and limits.
func (c *Client) Capabilities(ctx context.Context) (capabilities.Capabilities, error) {
	return c.router.Capabilities(ctx)
}

// Upload streams a file to the target daemon.
func (c *Client) Upload(ctx context.Context, req UploadRequest) (TransferResult, error) {
	return c.router.Upload(ctx, req)
}

// Download streams a file from the target daemon.
func (c *Client) Download(ctx context.Context, req DownloadRequest) (TransferResult, error) {
	return c.router.Download(ctx, req)
}

// Close tears down the runReader goroutine + WSS connection. Safe to
// call concurrently from signal handlers and deferred cleanup paths;
// only the first call performs the teardown.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		if c.cancel != nil {
			c.cancel()
			c.cancel = nil
		}
		if c.conn != nil {
			c.closeErr = c.conn.Close()
			c.conn = nil
		}
	})
	return c.closeErr
}

func resolveTLSConfig(opts Options) (*tls.Config, error) {
	if opts.TLSConfig != nil {
		return opts.TLSConfig, nil
	}
	tlsCfg, err := auth.RuntimeTLSConfig(opts.GatewayTLSMode, opts.CertPin)
	if err != nil {
		return nil, errcode.New("bad_config", "tls config: "+err.Error())
	}
	return tlsCfg, nil
}

func dial(ctx context.Context, opts Options) (*Client, error) {
	return dialWithReaderContext(ctx, ctx, opts)
}

func dialWithReaderContext(ctx, callCtx context.Context, opts Options) (*Client, error) {
	tlsCfg, err := resolveTLSConfig(opts)
	if err != nil {
		return nil, err
	}
	conn, err := wss.Dial(ctx, opts.GatewayURL, transport.Credentials{}, tlsCfg)
	if err != nil {
		return nil, fmt.Errorf("wss dial: %w", err)
	}
	helloBytes, err := handshake.Hello{
		Role:         "bridge",
		Name:         opts.AgentName,
		Secret:       opts.APIKey,
		TargetDaemon: opts.Target,
	}.Encode()
	if err != nil {
		_ = conn.Close()
		return nil, errcode.New("bad_config", "encode hello: "+err.Error())
	}
	if err := conn.Send(ctx, proto.Frame{Type: proto.FrameTypeHello, Payload: helloBytes}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("send hello: %w", err)
	}
	ack, err := conn.Recv(ctx)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("recv hello ack: %w", err)
	}
	if ack.Type == proto.FrameTypeError {
		_ = conn.Close()
		return nil, frameError(ack)
	}
	if ack.Type != proto.FrameTypeHelloAck {
		_ = conn.Close()
		return nil, errcode.New("protocol_error", fmt.Sprintf("unexpected ack type: %v", ack.Type))
	}
	c := &Client{conn: conn, opts: opts}
	if opts.E2EMode != "disabled" {
		if err := c.handshakeE2E(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("noise ik: %w", err)
		}
	}

	// Build the Router AFTER Hello and Noise IK complete so runReader never
	// races synchronous handshake frames on conn.Recv.
	bcfg := &config.BridgeConfig{
		GatewayURL:          opts.GatewayURL,
		AgentName:           opts.AgentName,
		APIKey:              opts.APIKey,
		GatewayTLSMode:      opts.GatewayTLSMode,
		CertPin:             opts.CertPin,
		TargetDaemon:        opts.Target,
		DaemonPubkey:        opts.DaemonPubkey,
		E2EMode:             opts.E2EMode,
		BridgeStaticKeyPath: opts.BridgeStaticKeyPath,
	}
	readerCtx, cancel := context.WithCancel(callCtx)
	rt, err := NewRouter(readerCtx, conn, []byte(opts.APIKey), bcfg)
	if err != nil {
		cancel()
		_ = conn.Close()
		return nil, errcode.New("bad_config", "router: "+err.Error())
	}
	c.router = rt
	c.cancel = cancel
	if c.session != nil {
		rt.installSession(c.session, c.sessionID)
	}
	go rt.runReader()
	return c, nil
}

// handshakeE2E runs the Noise IK initiator role over the live conn,
// using the bridge static key from disk and the target daemon's public
// key from opts. On success the session is stored on the Client so
// subsequent tool calls encrypt and authenticate Route payloads.
func (c *Client) handshakeE2E(ctx context.Context) error {
	bridgeKey, err := e2e.LoadStatic(c.opts.BridgeStaticKeyPath)
	if err != nil {
		return errcode.New("bad_config", fmt.Sprintf("load static key %q: %v", c.opts.BridgeStaticKeyPath, err))
	}
	daemonPub, err := e2e.PubFromBase64(c.opts.DaemonPubkey)
	if err != nil {
		return errcode.New("bad_config", "parse daemon_pubkey: "+err.Error())
	}
	prologue := []byte(fmt.Sprintf("agbridge/v1|%s|%s", c.opts.GatewayURL, c.opts.Target))

	var sid [8]byte
	if _, err := rand.Read(sid[:]); err != nil {
		return fmt.Errorf("sid rand: %w", err)
	}
	init, err := e2e.NewInitiator(bridgeKey, daemonPub, prologue)
	if err != nil {
		return fmt.Errorf("new initiator: %w", err)
	}
	msg1, err := init.WriteMessage1()
	if err != nil {
		return fmt.Errorf("write msg1: %w", err)
	}
	if err := c.conn.Send(ctx, proto.Frame{
		Type:    proto.FrameTypeNoiseInit,
		ReqID:   hex.EncodeToString(sid[:]),
		Payload: msg1,
	}); err != nil {
		return fmt.Errorf("send NoiseInit: %w", err)
	}
	resp, err := c.conn.Recv(ctx)
	if err != nil {
		return fmt.Errorf("recv NoiseResp: %w", err)
	}
	if resp.Type == proto.FrameTypeError {
		return frameError(resp)
	}
	if resp.Type != proto.FrameTypeNoiseResp {
		return errcode.New("protocol_error", fmt.Sprintf("expected NoiseResp, got type %d", resp.Type))
	}
	sess, err := init.ReadMessage2(resp.Payload)
	if err != nil {
		return errcode.New("handshake_failed", "read msg2: "+err.Error())
	}
	c.session = sess
	c.sessionID = sid
	return nil
}
