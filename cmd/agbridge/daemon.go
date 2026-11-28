//go:build !windows

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/pw0rld/agbridge/internal/auth"
	"github.com/pw0rld/agbridge/internal/bgproto"
	"github.com/pw0rld/agbridge/internal/capabilities"
	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/dialer"
	"github.com/pw0rld/agbridge/internal/e2e"
	"github.com/pw0rld/agbridge/internal/errcode"
	"github.com/pw0rld/agbridge/internal/execproto"
	"github.com/pw0rld/agbridge/internal/fileproto"
	"github.com/pw0rld/agbridge/internal/fsproto"
	"github.com/pw0rld/agbridge/internal/handshake"
	"github.com/pw0rld/agbridge/internal/proto"
	"github.com/pw0rld/agbridge/internal/sandbox"
	"github.com/pw0rld/agbridge/internal/searchproto"
	"github.com/pw0rld/agbridge/internal/state"
	"github.com/pw0rld/agbridge/internal/streamproto"
	"github.com/pw0rld/agbridge/internal/tools"
	"github.com/pw0rld/agbridge/internal/transport"
	"github.com/pw0rld/agbridge/internal/transport/wss"

	"path/filepath"
)

// maxFileBytes caps tools.ReadFile output daemon-side. var (not const)
// so smoke tests can raise it for bridge-cap testing. Do not mutate at
// runtime in production.
var maxFileBytes int64 = 10 << 20

func newDaemonCmd() *cobra.Command {
	var cfgPath, stateDir string
	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "Run the agent-side daemon",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := sandbox.RefuseRoot(); err != nil {
				return err
			}
			cfg, err := loadDaemonConfig(cfgPath, stateDir)
			if err != nil {
				return err
			}
			tlsCfg, err := auth.RuntimeTLSConfig(cfg.GatewayTLSMode, cfg.CertPin)
			if err != nil {
				return err
			}

			// Load Noise dependencies once (reused across reconnects).
			deps, err := loadDaemonE2EDeps(cfg)
			if err != nil {
				return err
			}

			ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer cancel()

			for {
				if ctx.Err() != nil {
					return nil
				}
				var conn *wss.Conn
				var lifecycle bool
				if err := dialer.Loop(ctx, func(c context.Context) error {
					cc, negotiated, derr := daemonDialAndHandshake(c, cfg, tlsCfg)
					if derr != nil {
						return derr
					}
					conn, lifecycle = cc, negotiated
					return nil
				}, dialer.Options{
					OnRetry: func(attempt int, err error, backoff time.Duration) {
						fmt.Fprintf(os.Stderr, "daemon: dial attempt %d failed (%v), retrying in %s\n",
							attempt+1, err, backoff.Round(time.Millisecond))
					},
				}); err != nil {
					return nil
				}
				fmt.Fprintln(os.Stderr, "daemon: handshake ok, awaiting Route frames")
				runDaemonSession(ctx, conn, cfg, deps, lifecycle)
				_ = conn.Close()
				if ctx.Err() != nil {
					return nil
				}
				fmt.Fprintln(os.Stderr, "daemon: connection lost, reconnecting…")
			}
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "", "path to daemon YAML config (legacy)")
	cmd.Flags().StringVar(&stateDir, "state-dir", "", "directory containing state.json + daemon_noise.key")
	return cmd
}

// loadDaemonConfig prefers stateDir/state.json when present; otherwise
// falls back to legacy --config YAML.
func loadDaemonConfig(cfgPath, stateDir string) (*config.DaemonConfig, error) {
	if stateDir != "" {
		statePath := filepath.Join(stateDir, "state.json")
		st, err := state.LoadDaemon(statePath)
		if err != nil {
			return nil, fmt.Errorf("load %s: %w", statePath, err)
		}
		if err := st.Validate(); err != nil {
			return nil, err
		}
		return daemonConfigFromState(st), nil
	}
	if cfgPath == "" {
		return nil, fmt.Errorf("daemon: either --state-dir or --config is required")
	}
	return config.LoadDaemon(cfgPath)
}

// effectiveDefaultWorkingDir resolves the daemon's advertised working dir:
// the configured value if set, else the daemon user's home, else "/".
func effectiveDefaultWorkingDir(cfg *config.DaemonConfig) string {
	if cfg.DefaultWorkingDir != "" {
		return cfg.DefaultWorkingDir
	}
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return h
	}
	return "/"
}

func daemonConfigFromState(s *state.DaemonState) *config.DaemonConfig {
	return &config.DaemonConfig{
		GatewayURL:           s.Gateway.URL,
		DaemonName:           s.DaemonName,
		RegistrationToken:    s.APIKey,
		CertPin:              s.Gateway.CertPin,
		GatewayTLSMode:       s.Gateway.TLSMode,
		ExecEnabled:          s.ExecEnabled,
		EnvAllowlist:         s.EnvAllowlist,
		ForbiddenPorts:       s.ForbiddenPorts,
		E2EMode:              s.E2EMode,
		NoiseStaticKeyPath:   s.NoiseStaticKeyPath,
		AllowedBridgePubkeys: s.AllowedBridgePubkeys,
		DefaultWorkingDir:    s.DefaultWorkingDir,
	}
}

// daemonDialAndHandshake dials the gateway and runs the daemon-side
// handshake. On any failure the new conn is closed.
func daemonDialAndHandshake(ctx context.Context, cfg *config.DaemonConfig, tlsCfg *tls.Config) (*wss.Conn, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := wss.Dial(ctx, cfg.GatewayURL, transport.Credentials{}, tlsCfg)
	if err != nil {
		return nil, false, err
	}
	hello := handshake.Hello{
		Role: "daemon", Name: cfg.DaemonName, Secret: cfg.RegistrationToken,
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

// daemonE2EDeps is the cached E2E configuration shared across reconnects.
// Nil when cfg.E2EMode == "disabled".
type daemonE2EDeps struct {
	noiseKey    *e2e.StaticKey
	allowedPubs [][]byte
	prologue    []byte
	mode        string // "optional" | "required"
}

// loadDaemonE2EDeps validates and loads Noise key material + ACL once at
// startup. Returns nil deps for e2e_mode="disabled".
func loadDaemonE2EDeps(cfg *config.DaemonConfig) (*daemonE2EDeps, error) {
	if cfg.E2EMode == "disabled" {
		return nil, nil
	}
	sk, err := e2e.LoadStatic(cfg.NoiseStaticKeyPath)
	if err != nil {
		return nil, fmt.Errorf("daemon: load noise static key %q: %w", cfg.NoiseStaticKeyPath, err)
	}
	var pubs [][]byte
	for i, b64 := range cfg.AllowedBridgePubkeys {
		pub, err := e2e.PubFromBase64(b64)
		if err != nil {
			return nil, fmt.Errorf("daemon: allowed_bridge_pubkeys[%d]: %w", i, err)
		}
		pubs = append(pubs, pub)
	}
	return &daemonE2EDeps{
		noiseKey:    sk,
		allowedPubs: pubs,
		prologue:    []byte(fmt.Sprintf("agbridge/v1|%s|%s", cfg.GatewayURL, cfg.DaemonName)),
		mode:        cfg.E2EMode,
	}, nil
}

// runDaemonSession receives frames on the daemon's persistent gateway connection.
// Each negotiated bridge lease has its own request context, channels, and Noise
// state. A legacy gateway has no lifecycle frames, so its connection keeps the
// previous connection-scoped behavior until a Noise handshake identifies
// a new bridge session.
func runDaemonSession(parent context.Context, conn *wss.Conn, cfg *config.DaemonConfig, deps *daemonE2EDeps, lifecycle bool) {
	connCtx, cancel := context.WithCancel(parent)
	defer cancel()
	defer conn.Close()
	bgReg := tools.NewBgRegistry()
	newLease := func() *daemonState {
		ctx, stop := context.WithCancel(connCtx)
		return &daemonState{
			ctx: ctx, cancel: stop, connCtx: connCtx, cfg: cfg, conn: conn, e2e: deps,
			writes: make(map[string]*writeSlot), streams: make(map[string]*streamSlot), bgReg: bgReg,
		}
	}

	var active *daemonState
	var leaseID string
	if !lifecycle {
		active = newLease()
	}
	defer func() {
		if active != nil {
			active.cancel()
		}
	}()

	for {
		f, err := conn.Recv(connCtx)
		if err != nil {
			return
		}
		switch f.Type {
		case proto.FrameTypeSessionStart:
			if !lifecycle || active != nil || f.ReqID == "" {
				return
			}
			active, leaseID = newLease(), f.ReqID
		case proto.FrameTypeSessionEnd:
			if !lifecycle || active == nil || f.ReqID != leaseID {
				return
			}
			if err := active.drain(); err != nil {
				return
			}
			if err := conn.Send(connCtx, proto.Frame{Type: proto.FrameTypeSessionEndAck, ReqID: leaseID}); err != nil {
				return
			}
			active = nil
		case proto.FrameTypeNoiseInit:
			if active == nil {
				continue
			}
			candidate := active
			if !lifecycle {
				candidate = newLease()
			}
			response, accepted := candidate.prepareNoise(f)
			if !lifecycle {
				if accepted {
					if err := active.drain(); err != nil {
						candidate.cancel()
						return
					}
					active = candidate
				} else {
					candidate.cancel()
				}
			}
			if err := conn.Send(connCtx, response); err != nil {
				return
			}
		case proto.FrameTypeRoute:
			if active == nil {
				continue
			}
			innerBytes, err := active.unwrapRoute(f.Payload)
			if err != nil {
				continue
			}
			inner, err := proto.Decode(innerBytes)
			if err != nil {
				continue
			}
			active.started = true
			active.dispatch(active.ctx, inner)
		}
	}
}

// drain cancels this lease's handlers and waits for their cleanup before
// granting a new session. A stuck filesystem call must not block reconnect.
func (s *daemonState) drain() error {
	s.cancel()
	ctx, cancel := context.WithTimeout(s.connCtx, 2*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		s.requests.Wait()
		close(done)
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-done:
		return nil
	}
}

type writeSlot struct {
	inbound chan fileproto.FileChunk
	done    chan struct{}
}

const fileChunkIdleTimeout = time.Minute

func (slot *writeSlot) nextChunk(ctx context.Context, timeout time.Duration) (fileproto.FileChunk, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case c := <-slot.inbound:
		return c, nil
	case <-ctx.Done():
		return fileproto.FileChunk{}, ctx.Err()
	case <-timer.C:
		return fileproto.FileChunk{}, context.DeadlineExceeded
	}
}

type streamSlot struct {
	inbound chan streamproto.StreamData
	cancel  context.CancelFunc
}

type daemonState struct {
	ctx      context.Context
	cancel   context.CancelFunc
	connCtx  context.Context
	requests sync.WaitGroup
	started  bool // only the connection reader accesses this
	cfg      *config.DaemonConfig
	conn     *wss.Conn
	e2e      *daemonE2EDeps // nil when e2e_mode == "disabled"
	mu       sync.Mutex
	writes   map[string]*writeSlot
	streams  map[string]*streamSlot
	bgReg    *tools.BgRegistry

	// Active E2E session for this lease.
	sessionMu sync.Mutex
	session   *e2e.Session
	sessionID [8]byte

	// sendMu serializes Encrypt + WSS Send so nonce consumption matches
	// wire order. noise.CipherState.Encrypt is not concurrent-safe, and
	// even if it were, encrypting outside the WSS write lock would let
	// goroutines reorder ciphertexts on the wire — the receiver's
	// monotone recv counter would desync permanently. See F4 root cause
	// and internal/e2e/session_concurrent_test.go.
	sendMu sync.Mutex
}

func (s *daemonState) dispatch(ctx context.Context, inner proto.Frame) {
	switch inner.Type {
	case proto.FrameTypePing:
		s.sendInner(ctx, proto.Frame{Type: proto.FrameTypePong, ReqID: inner.ReqID})
	case proto.FrameTypeExecRequest:
		s.requests.Go(func() { s.handleExec(ctx, inner) })
	case proto.FrameTypeFileReadRequest:
		s.requests.Go(func() { s.handleRead(ctx, inner) })
	case proto.FrameTypeFileWriteRequest:
		if slot := s.beginWrite(inner.ReqID); slot != nil {
			s.requests.Go(func() { s.handleWrite(ctx, inner, slot) })
		}
	case proto.FrameTypeFileEditRequest:
		s.requests.Go(func() { s.handleEdit(ctx, inner) })
	case proto.FrameTypeListDirRequest:
		s.requests.Go(func() { s.handleListDir(ctx, inner) })
	case proto.FrameTypeStatRequest:
		s.requests.Go(func() { s.handleStat(ctx, inner) })
	case proto.FrameTypeUploadRequest:
		req, err := fileproto.DecodeUploadRequest(inner.Payload)
		if err != nil {
			s.requests.Go(func() { s.emitFileComplete(ctx, inner.ReqID, fileproto.FileComplete{Err: "bad_payload"}) })
			return
		}
		var slot *writeSlot
		if req.Source == "chunks" {
			slot = s.beginWrite(inner.ReqID)
			if slot == nil {
				return
			}
		}
		s.requests.Go(func() { s.handleUpload(ctx, inner.ReqID, req, slot) })
	case proto.FrameTypeDownloadRequest:
		s.requests.Go(func() { s.handleDownload(ctx, inner) })
	case proto.FrameTypeBgExecRequest:
		s.requests.Go(func() { s.handleBgExec(ctx, inner) })
	case proto.FrameTypeSearchRequest:
		s.requests.Go(func() { s.handleSearch(ctx, inner) })
	case proto.FrameTypeCapabilitiesRequest:
		s.requests.Go(func() { s.handleCapabilities(ctx, inner) })
	case proto.FrameTypeFileChunk:
		s.deliverFileChunk(ctx, inner)
	case proto.FrameTypeStreamOpen:
		req, err := streamproto.DecodeStreamOpen(inner.Payload)
		if err != nil {
			return
		}
		slot, streamCtx := s.beginStream(ctx, req.StreamID)
		s.requests.Go(func() { s.handleStreamOpen(streamCtx, req, slot) })
	case proto.FrameTypeStreamData:
		s.deliverStreamData(ctx, inner)
	case proto.FrameTypeStreamClose:
		s.closeStream(inner.ReqID)
	}
}

func (s *daemonState) sendInner(ctx context.Context, inner proto.Frame) {
	encoded, err := inner.Encode()
	if err != nil {
		return
	}

	// Encrypt + WSS Send must be a single critical section so nonce
	// consumption matches wire order. See sendMu comment on daemonState.
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	// An old handler may still be unwinding. Check its context after taking
	// the send lock rather than writing on behalf of the active lease.
	if ctx.Err() != nil {
		return
	}

	s.sessionMu.Lock()
	sess := s.session
	sid := s.sessionID
	s.sessionMu.Unlock()

	var payload []byte
	if sess != nil {
		ct, err := sess.Encrypt(sid[:], encoded)
		if err != nil {
			return
		}
		payload = make([]byte, 8+len(ct))
		copy(payload, sid[:])
		copy(payload[8:], ct)
	} else {
		payload = encoded
	}
	// Keep an in-progress write on the persistent connection. end waits for
	// handlers before acknowledging; a blocked write is bounded by transport.
	_ = s.conn.Send(s.connCtx, proto.Frame{Type: proto.FrameTypeRoute, Payload: payload})
}

// unwrapRoute extracts the inner frame bytes from a Route payload. If a
// session is active the payload is AEAD-decrypted (after stripping the
// 8-byte session_id prefix). When e2e_mode == "required" and no session
// exists, plaintext Route is rejected outright.
func (s *daemonState) unwrapRoute(payload []byte) ([]byte, error) {
	s.sessionMu.Lock()
	sess := s.session
	sid := s.sessionID
	s.sessionMu.Unlock()

	if sess == nil {
		if s.e2e != nil && s.e2e.mode == "required" {
			return nil, errors.New("plaintext Route refused under e2e_mode=required")
		}
		return payload, nil
	}
	if len(payload) < 8 {
		return nil, errors.New("route payload too short for sid")
	}
	var got [8]byte
	copy(got[:], payload[:8])
	if got != sid {
		return nil, errors.New("route sid mismatch")
	}
	plain, err := sess.Decrypt(sid[:], payload[8:])
	if err != nil {
		return nil, fmt.Errorf("aead decrypt: %w", err)
	}
	return plain, nil
}

// prepareNoise initializes the Noise session before any route frames are
// dispatched. The reader sends the response only after any previous lease
// has stopped, preserving the session's identity for every handler.
func (s *daemonState) prepareNoise(f proto.Frame) (proto.Frame, bool) {
	fail := proto.Frame{Type: proto.FrameTypeError, ReqID: f.ReqID, Payload: []byte("handshake_failed")}
	if s.started || s.session != nil {
		return fail, false
	}
	if s.e2e == nil {
		return proto.Frame{Type: proto.FrameTypeError, ReqID: f.ReqID, Payload: []byte("e2e_disabled")}, false
	}
	sidBytes, err := hex.DecodeString(f.ReqID)
	if err != nil || len(sidBytes) != 8 {
		fmt.Fprintf(os.Stderr, "daemon: NoiseInit bad sid: %v\n", err)
		return fail, false
	}
	resp, err := e2e.NewResponder(s.e2e.noiseKey, s.e2e.prologue)
	if err != nil {
		fmt.Fprintf(os.Stderr, "daemon: NewResponder: %v\n", err)
		return fail, false
	}
	peer, err := resp.ReadMessage1(f.Payload)
	if err != nil {
		fmt.Fprintf(os.Stderr, "daemon: NoiseInit ReadMessage1: %v\n", err)
		return fail, false
	}
	if !s.peerAllowed(peer) {
		fmt.Fprintf(os.Stderr, "daemon: NoiseInit peer not in allowlist\n")
		return fail, false
	}
	msg2, sess, err := resp.WriteMessage2()
	if err != nil {
		fmt.Fprintf(os.Stderr, "daemon: WriteMessage2: %v\n", err)
		return fail, false
	}
	var sid [8]byte
	copy(sid[:], sidBytes)

	s.sessionMu.Lock()
	s.session = sess
	s.sessionID = sid
	s.sessionMu.Unlock()

	return proto.Frame{Type: proto.FrameTypeNoiseResp, ReqID: f.ReqID, Payload: msg2}, true
}

func (s *daemonState) peerAllowed(peer []byte) bool {
	if s.e2e == nil {
		return false
	}
	if len(s.e2e.allowedPubs) == 0 {
		// e2e_mode=required + empty allowlist is rejected at startup
		// (loadDaemonE2EDeps), so we only land here in optional mode.
		// In that case the operator has not pinned any specific bridge —
		// accept whoever the gateway has authenticated.
		return s.e2e.mode == "optional"
	}
	for _, a := range s.e2e.allowedPubs {
		if bytes.Equal(a, peer) {
			return true
		}
	}
	return false
}

func (s *daemonState) handleExec(ctx context.Context, inner proto.Frame) {
	req, err := execproto.DecodeExecRequest(inner.Payload)
	if err != nil {
		s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeError, ReqID: inner.ReqID, Payload: []byte("bad_payload")})
		return
	}
	onChunk := func(c execproto.ExecChunk) {
		chunkPayload, _ := c.Encode()
		s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeExecChunk, ReqID: inner.ReqID, Payload: chunkPayload})
	}
	complete, runErr := tools.Exec(ctx, req, s.cfg.ExecEnabled, s.cfg.EnvAllowlist, onChunk)
	if runErr != nil {
		code := "exec_failed"
		detail := ""
		if runErr == tools.ErrExecDisabled {
			code = "tool_forbidden"
			detail = "exec disabled on this daemon"
		}
		s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeError, ReqID: inner.ReqID, Payload: errcode.EncodeFramePayload(code, detail)})
		return
	}
	completePayload, _ := complete.Encode()
	s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeExecComplete, ReqID: inner.ReqID, Payload: completePayload})
}

// handleCapabilities answers a FrameTypeCapabilitiesRequest with the
// daemon's current sandbox + meta. Lets an AI agent introspect what
// it's allowed to do instead of discovering by trial-and-error.
func (s *daemonState) handleCapabilities(ctx context.Context, inner proto.Frame) {
	hostname, _ := os.Hostname()
	caps := capabilities.Capabilities{
		DaemonName:        s.cfg.DaemonName,
		DaemonHostname:    hostname,
		ExecEnabled:       s.cfg.ExecEnabled,
		EnvAllowlist:      append([]string(nil), s.cfg.EnvAllowlist...),
		ForbiddenPorts:    append([]int(nil), s.cfg.ForbiddenPorts...),
		MaxFileBytes:      maxFileBytes,
		AgbridgeVersion:   agbridgeVersion,
		DefaultWorkingDir: effectiveDefaultWorkingDir(s.cfg),
	}
	payload, _ := caps.Encode()
	s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeCapabilitiesResponse, ReqID: inner.ReqID, Payload: payload})
}

func (s *daemonState) handleListDir(ctx context.Context, inner proto.Frame) {
	req, err := fsproto.DecodeListDirRequest(inner.Payload)
	if err != nil {
		payload, _ := fsproto.ListDirResponse{Err: "bad_payload"}.Encode()
		s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeListDirResponse, ReqID: inner.ReqID, Payload: payload})
		return
	}
	resp := tools.ListDirectoryContext(ctx, req)
	payload, _ := resp.Encode()
	s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeListDirResponse, ReqID: inner.ReqID, Payload: payload})
}

func (s *daemonState) handleStat(ctx context.Context, inner proto.Frame) {
	req, err := fsproto.DecodeStatRequest(inner.Payload)
	if err != nil {
		payload, _ := fsproto.StatResponse{Err: "bad_payload"}.Encode()
		s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeStatResponse, ReqID: inner.ReqID, Payload: payload})
		return
	}
	resp := tools.Stat(req)
	payload, _ := resp.Encode()
	s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeStatResponse, ReqID: inner.ReqID, Payload: payload})
}

func (s *daemonState) handleUpload(ctx context.Context, reqID string, req fileproto.UploadRequest, slot *writeSlot) {
	var complete fileproto.FileComplete
	switch req.Source {
	case "chunks":
		next := func() (fileproto.FileChunk, error) {
			return slot.nextChunk(ctx, fileChunkIdleTimeout)
		}
		complete, _ = tools.UploadChunks(ctx, req, next)
		s.endWrite(reqID, slot)
	case "url":
		complete, _ = tools.UploadURL(ctx, req)
	default:
		complete = fileproto.FileComplete{
			Err:       "bad_payload",
			ErrDetail: "source must be 'chunks' or 'url', got " + req.Source,
		}
	}
	s.emitFileComplete(ctx, reqID, complete)
}

func (s *daemonState) handleDownload(ctx context.Context, inner proto.Frame) {
	req, err := fileproto.DecodeDownloadRequest(inner.Payload)
	if err != nil {
		s.emitFileComplete(ctx, inner.ReqID, fileproto.FileComplete{Err: "bad_payload"})
		return
	}
	// Reuse ReadFile but with the larger upload cap so 100 MB+ files can flow.
	rdReq := fileproto.FileReadRequest{Path: req.SrcPath, Offset: req.Offset, Limit: req.Limit}
	onChunk := func(c fileproto.FileChunk) {
		payload, _ := c.Encode()
		s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeFileChunk, ReqID: inner.ReqID, Payload: payload})
	}
	complete, _ := tools.ReadFile(ctx, rdReq, tools.UploadMaxBytes, onChunk)
	s.emitFileComplete(ctx, inner.ReqID, complete)
}

func (s *daemonState) handleSearch(ctx context.Context, inner proto.Frame) {
	req, err := searchproto.DecodeSearchRequest(inner.Payload)
	if err != nil {
		payload, _ := searchproto.SearchResponse{Err: "bad_payload"}.Encode()
		s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeSearchResponse, ReqID: inner.ReqID, Payload: payload})
		return
	}
	resp := tools.SearchContext(ctx, req)
	payload, _ := resp.Encode()
	s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeSearchResponse, ReqID: inner.ReqID, Payload: payload})
}

func (s *daemonState) handleBgExec(ctx context.Context, inner proto.Frame) {
	req, err := bgproto.DecodeBgExecRequest(inner.Payload)
	if err != nil {
		payload, _ := bgproto.BgExecResponse{Action: "unknown", Err: "bad_payload"}.Encode()
		s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeBgExecResponse, ReqID: inner.ReqID, Payload: payload})
		return
	}
	var resp bgproto.BgExecResponse
	switch req.Action {
	case "start":
		resp = s.bgReg.StartBg(req, s.cfg.ExecEnabled, s.cfg.EnvAllowlist)
	case "status":
		resp = s.bgReg.Status(req)
	case "logs":
		resp = s.bgReg.Logs(req)
	case "kill":
		resp = s.bgReg.Kill(req)
	case "list":
		resp = s.bgReg.List()
	default:
		resp = bgproto.BgExecResponse{Action: req.Action, Err: "bad_payload",
			ErrDetail: "action must be start|status|logs|kill|list"}
	}
	payload, _ := resp.Encode()
	s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeBgExecResponse, ReqID: inner.ReqID, Payload: payload})
}

func (s *daemonState) handleEdit(ctx context.Context, inner proto.Frame) {
	req, err := fileproto.DecodeFileEditRequest(inner.Payload)
	if err != nil {
		s.emitFileComplete(ctx, inner.ReqID, fileproto.FileComplete{Err: "bad_payload"})
		return
	}
	complete, _ := tools.EditFile(ctx, req, maxFileBytes)
	s.emitFileComplete(ctx, inner.ReqID, complete)
}

func (s *daemonState) handleRead(ctx context.Context, inner proto.Frame) {
	req, err := fileproto.DecodeFileReadRequest(inner.Payload)
	if err != nil {
		s.emitFileComplete(ctx, inner.ReqID, fileproto.FileComplete{Err: "bad_payload"})
		return
	}
	onChunk := func(c fileproto.FileChunk) {
		payload, _ := c.Encode()
		s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeFileChunk, ReqID: inner.ReqID, Payload: payload})
	}
	complete, _ := tools.ReadFile(ctx, req, maxFileBytes, onChunk)
	s.emitFileComplete(ctx, inner.ReqID, complete)
}

func (s *daemonState) beginWrite(reqID string) *writeSlot {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writes[reqID] != nil {
		return nil
	}
	slot := &writeSlot{inbound: make(chan fileproto.FileChunk, 8), done: make(chan struct{})}
	s.writes[reqID] = slot
	return slot
}

func (s *daemonState) endWrite(reqID string, slot *writeSlot) {
	close(slot.done)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writes[reqID] == slot {
		delete(s.writes, reqID)
	}
}

func (s *daemonState) handleWrite(ctx context.Context, inner proto.Frame, slot *writeSlot) {
	req, err := fileproto.DecodeFileWriteRequest(inner.Payload)
	if err != nil {
		s.endWrite(inner.ReqID, slot)
		s.emitFileComplete(ctx, inner.ReqID, fileproto.FileComplete{Err: "bad_payload"})
		return
	}
	next := func() (fileproto.FileChunk, error) {
		return slot.nextChunk(ctx, fileChunkIdleTimeout)
	}
	complete, _ := tools.WriteFile(ctx, req, maxFileBytes, next)
	s.endWrite(inner.ReqID, slot)
	s.emitFileComplete(ctx, inner.ReqID, complete)
}

func (s *daemonState) emitFileComplete(ctx context.Context, reqID string, c fileproto.FileComplete) {
	payload, _ := c.Encode()
	s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeFileComplete, ReqID: reqID, Payload: payload})
}

func (s *daemonState) deliverFileChunk(ctx context.Context, inner proto.Frame) {
	s.mu.Lock()
	slot, ok := s.writes[inner.ReqID]
	s.mu.Unlock()
	if !ok {
		return
	}
	c, err := fileproto.DecodeFileChunk(inner.Payload)
	if err != nil {
		return
	}
	select {
	case slot.inbound <- c:
	case <-slot.done:
	case <-ctx.Done():
	}
}

func (s *daemonState) beginStream(parent context.Context, streamID string) (*streamSlot, context.Context) {
	ctx, cancel := context.WithCancel(parent)
	slot := &streamSlot{inbound: make(chan streamproto.StreamData, 64), cancel: cancel}
	s.mu.Lock()
	s.streams[streamID] = slot
	s.mu.Unlock()
	return slot, ctx
}

func (s *daemonState) handleStreamOpen(ctx context.Context, req streamproto.StreamOpen, slot *streamSlot) {
	defer func() {
		s.mu.Lock()
		delete(s.streams, req.StreamID)
		s.mu.Unlock()
		slot.cancel()
	}()
	sender := func(f proto.Frame) error {
		s.sendInner(ctx, f)
		return nil
	}
	_ = tools.HandleStreamOpen(ctx, req, s.cfg.ForbiddenPorts, slot.inbound, sender)
}

func (s *daemonState) deliverStreamData(ctx context.Context, inner proto.Frame) {
	s.mu.Lock()
	slot, ok := s.streams[inner.ReqID]
	s.mu.Unlock()
	if !ok {
		return
	}
	d, err := streamproto.DecodeStreamData(inner.Payload)
	if err != nil {
		return
	}
	select {
	case slot.inbound <- d:
	case <-ctx.Done():
	}
}

func (s *daemonState) closeStream(streamID string) {
	s.mu.Lock()
	slot, ok := s.streams[streamID]
	s.mu.Unlock()
	if ok {
		slot.cancel()
	}
}
