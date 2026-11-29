// Package gateway is the rendezvous server. Phase 2 handles handshake-time
// auth, maintains a registry of online daemons, and routes Route frames from
// bridge to the named daemon target.
package gateway

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/pw0rld/agbridge/internal/audit"
	"github.com/pw0rld/agbridge/internal/auth"
	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/errcode"
	"github.com/pw0rld/agbridge/internal/handshake"
	"github.com/pw0rld/agbridge/internal/proto"
	"github.com/pw0rld/agbridge/internal/transport/wss"
)

const (
	helloTimeout      = 10 * time.Second
	firstRouteTimeout = 10 * time.Second
	sessionEndTimeout = 3 * time.Second // includes the daemon's 2s drain window and the round trip
	relayErrorTimeout = time.Second
)

// daemonProbeTimeout bounds the active WebSocket Ping check sent to an
// existing daemon connection before evicting it as a dead/zombie socket.
var daemonProbeTimeout = 750 * time.Millisecond

// connIO is the subset of *wss.Conn used by handlers; declared here so
// tests can substitute stubs.
type connIO interface {
	Recv(context.Context) (proto.Frame, error)
	Send(context.Context, proto.Frame) error
	Close() error
}

// Instance bundles everything the caller (cmd/agbridge or tests) needs to
// drive a running gateway: the listener address, the credential registry
// (for hot reload via Replace), the live-session table (for revoking
// sessions whose creds were removed/rotated), and graceful connection drain.
type Instance struct {
	Addr     net.Addr
	Creds    *CredRegistry
	Sessions *SessionTable

	ln         *wss.Listener
	wg         sync.WaitGroup
	acceptDone chan struct{}
}

// Close stops accepting new connections on the gateway listener.
func (inst *Instance) Close() error {
	if inst.ln != nil {
		return inst.ln.Close()
	}
	return nil
}

// Wait blocks until the accept loop has exited and all active connection
// goroutines have finished (including their deferred conn_close audit writes),
// or until ctx expires.
func (inst *Instance) Wait(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		if inst.acceptDone != nil {
			<-inst.acceptDone
		}
		inst.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Run starts the gateway and returns an Instance handle.
// Equivalent to RunWithHandler(..., nil).
func Run(ctx context.Context, tlsCfg *tls.Config, cfg *config.GatewayConfig, aud *audit.Writer) (*Instance, error) {
	return RunWithHandler(ctx, tlsCfg, cfg, aud, nil)
}

// RunWithHandler is like Run but mounts extra under non-WS routes on the
// shared TLS:443 listener. Used to expose POST /v1/enroll and GET /healthz.
func RunWithHandler(ctx context.Context, tlsCfg *tls.Config, cfg *config.GatewayConfig, aud *audit.Writer, extra http.Handler) (*Instance, error) {
	ln, err := wss.ListenWithHandler(ctx, cfg.Listen, tlsCfg, extra)
	if err != nil {
		return nil, err
	}
	reg := NewRegistry()
	inst := &Instance{
		Addr:       ln.Addr(),
		Creds:      NewCredRegistry(cfg),
		Sessions:   NewSessionTable(),
		ln:         ln,
		acceptDone: make(chan struct{}),
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		defer close(inst.acceptDone)
		for {
			c, err := ln.Accept(ctx)
			if err != nil {
				if !errors.Is(err, net.ErrClosed) && ctx.Err() == nil {
					slog.Error("gateway accept failed", "err", err)
				}
				return
			}
			inst.wg.Add(1)
			go func(conn *wss.Conn) {
				defer inst.wg.Done()
				handleConn(ctx, conn, inst, reg, aud)
			}(c)
		}
	}()
	return inst, nil
}

func handleConn(ctx context.Context, c connIO, inst *Instance, reg *Registry, aud *audit.Writer) {
	defer c.Close()
	helloCtx, cancel := context.WithTimeout(ctx, helloTimeout)
	hello, ok := readHello(helloCtx, c)
	cancel()
	if !ok {
		_ = aud.Append(map[string]any{"event": "handshake_malformed"})
		return
	}
	switch hello.Role {
	case "daemon":
		handleDaemon(ctx, c, hello, inst, reg, aud)
	case "bridge":
		handleBridge(ctx, c, hello, inst, reg, aud)
	default:
		sendErrFrame(ctx, c, "unknown_role")
		_ = aud.Append(map[string]any{"event": "auth_failed", "reason": "unknown_role", "name": hello.Name})
	}
}

func readHello(ctx context.Context, c connIO) (handshake.Hello, bool) {
	f, err := c.Recv(ctx)
	if err != nil || f.Type != proto.FrameTypeHello {
		return handshake.Hello{}, false
	}
	h, err := handshake.DecodeHello(f.Payload)
	if err != nil {
		return handshake.Hello{}, false
	}
	return h, true
}

func handleDaemon(ctx context.Context, c connIO, h handshake.Hello, inst *Instance, reg *Registry, aud *audit.Writer) {
	entry, ok := inst.Creds.LookupDaemon(h.Name)
	if !ok || !auth.SecretMatches(h.Secret, entry.TokenHash) {
		sendErrFrame(ctx, c, "auth_failed")
		_ = aud.Append(map[string]any{"event": "auth_failed", "role": "daemon", "name": h.Name})
		return
	}

	// newPendingDaemonProxy gates incoming bridge acquire calls on proxy.ready
	// without holding proxy.mu across network Send(HelloAck).
	proxy := newPendingDaemonProxy(c, h.SessionLifecycle)
	if err := reg.Register(h.Name, proxy); err != nil {
		oldProxy, exists := reg.Lookup(h.Name)
		if exists {
			probeCtx, probeCancel := context.WithTimeout(ctx, daemonProbeTimeout)
			alive := oldProxy.probe(probeCtx)
			probeCancel()
			if alive {
				sendErrFrame(ctx, c, "duplicate_daemon")
				_ = aud.Append(map[string]any{"event": "auth_failed", "role": "daemon", "name": h.Name, "reason": "duplicate"})
				return
			}
			if reg.CompareAndReplace(h.Name, oldProxy, proxy) {
				oldProxy.Close()
				_ = aud.Append(map[string]any{"event": "daemon_superseded", "role": "daemon", "name": h.Name})
			} else if rerr := reg.Register(h.Name, proxy); rerr != nil {
				sendErrFrame(ctx, c, "duplicate_daemon")
				_ = aud.Append(map[string]any{"event": "auth_failed", "role": "daemon", "name": h.Name, "reason": "duplicate"})
				return
			}
		} else if rerr := reg.Register(h.Name, proxy); rerr != nil {
			sendErrFrame(ctx, c, "duplicate_daemon")
			_ = aud.Append(map[string]any{"event": "auth_failed", "role": "daemon", "name": h.Name, "reason": "duplicate"})
			return
		}
	}
	defer reg.UnregisterProxy(h.Name, proxy)
	defer proxy.Close()

	_, release := inst.Sessions.Register(&Session{
		Role: "daemon", Name: h.Name, KeyHash: entry.TokenHash, Conn: c,
	})
	defer release()

	var ack proto.Frame
	ack.Type = proto.FrameTypeHelloAck
	if h.SessionLifecycle {
		ack.Payload = []byte(handshake.SessionLifecycleV1)
	}
	ackCtx, ackCancel := context.WithTimeout(ctx, helloTimeout)
	err := c.Send(ackCtx, ack)
	ackCancel()
	if err != nil {
		proxy.Close()
		return
	}
	proxy.markReady()

	_ = aud.Append(map[string]any{"event": "auth_ok", "role": "daemon", "name": h.Name})
	// Pair the auth_ok with a conn_close on the way out so the audit log is
	// a complete connect/disconnect ledger — operators consuming the log
	// can detect when a daemon goes offline without polling.
	defer func() {
		_ = aud.Append(map[string]any{"event": "conn_close", "role": "daemon", "name": h.Name})
	}()
	// Read loop owned by handleDaemon (not by any individual bridge): each
	// frame is routed to the currently-subscribed bridge outbox or dropped
	// if no bridge is connected.
	for {
		f, err := c.Recv(ctx)
		if err != nil {
			proxy.Close()
			return
		}
		proxy.deliver(f)
	}
}

func handleBridge(ctx context.Context, c connIO, h handshake.Hello, inst *Instance, reg *Registry, aud *audit.Writer) {
	entry, ok := inst.Creds.LookupAgent(h.Name)
	if !ok || !auth.SecretMatches(h.Secret, entry.APIKeyHash) {
		sendErrFrame(ctx, c, "auth_failed")
		_ = aud.Append(map[string]any{"event": "auth_failed", "role": "bridge", "name": h.Name})
		return
	}
	if !contains(entry.AllowedDaemons, h.TargetDaemon) {
		sendErrFrame(ctx, c, "daemon_not_allowed")
		_ = aud.Append(map[string]any{"event": "authz_failed", "role": "bridge", "name": h.Name, "target": h.TargetDaemon})
		return
	}

	// Lightweight read-only status probe: report daemon liveness & busy state
	// without contending on proxy.acquire or disturbing active tool calls.
	if h.StatusOnly {
		info := handshake.StatusInfo{LastPongAgeMs: -1}
		if proxy, online := reg.Lookup(h.TargetDaemon); online && !proxy.IsClosed() {
			info.Online = true
			info.Busy = proxy.IsBusy()
			info.LastPongAgeMs = proxy.LastPongAgeMs()
		}
		payload, _ := json.Marshal(info)
		ackCtx, ackCancel := context.WithTimeout(ctx, helloTimeout)
		_ = c.Send(ackCtx, proto.Frame{Type: proto.FrameTypeHelloAck, Payload: payload})
		ackCancel()
		_ = aud.Append(map[string]any{
			"event":  "status_probe",
			"role":   "bridge",
			"name":   h.Name,
			"target": h.TargetDaemon,
			"online": info.Online,
			"busy":   info.Busy,
		})
		return
	}

	proxy, ok := reg.Lookup(h.TargetDaemon)
	if !ok {
		sendErrFrame(ctx, c, "daemon_offline")
		_ = aud.Append(map[string]any{"event": "route_failed", "reason": "daemon_offline", "target": h.TargetDaemon})
		return
	}

	bridgeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	lease, err := proxy.acquireWithCancel(bridgeCtx, cancel, c)
	if err != nil {
		code := err.Error()
		if errors.Is(err, context.DeadlineExceeded) {
			code = "timeout"
		} else if errors.Is(err, context.Canceled) {
			code = "canceled"
		}
		sendErrFrame(ctx, c, code)
		_ = aud.Append(map[string]any{"event": "route_failed", "reason": code, "target": h.TargetDaemon})
		return
	}
	defer func() {
		cancel()
		endCtx, endCancel := context.WithTimeout(ctx, sessionEndTimeout)
		defer endCancel()
		proxy.end(endCtx, lease)
	}()

	_, release := inst.Sessions.Register(&Session{
		Role: "bridge", Name: h.Name, KeyHash: entry.APIKeyHash, Conn: c,
	})
	defer release()

	if proxy.lifecycle {
		if err := proxy.conn.Send(bridgeCtx, proto.Frame{Type: proto.FrameTypeSessionStart, ReqID: lease.id}); err != nil {
			proxy.Close()
			sendErrFrame(ctx, c, "daemon_send_failed")
			return
		}
	}
	ackCtx, ackCancel := context.WithTimeout(ctx, helloTimeout)
	err = c.Send(ackCtx, proto.Frame{Type: proto.FrameTypeHelloAck})
	ackCancel()
	if err != nil {
		return
	}
	_ = aud.Append(map[string]any{"event": "auth_ok", "role": "bridge", "name": h.Name, "target": h.TargetDaemon})
	defer func() {
		_ = aud.Append(map[string]any{"event": "conn_close", "role": "bridge", "name": h.Name, "target": h.TargetDaemon})
	}()

	// A daemon disconnect must interrupt the bridge reader independently of
	// whether a new request arrives. Recv cancellation leaves its writer
	// available briefly for the terminal error.
	go func() {
		select {
		case <-proxy.done:
			cancel()
		case <-bridgeCtx.Done():
		}
	}()

	apiKey := []byte(h.Secret)
	initialCtx, stopInitial := context.WithTimeout(bridgeCtx, firstRouteTimeout)
	defer stopInitial()
	readCtx := initialCtx

	// bridge → daemon main loop.
	for {
		f, err := c.Recv(readCtx)
		if err != nil {
			select {
			case <-proxy.done:
				sendErrFrame(ctx, c, "daemon_recv_failed")
			default:
				if readCtx == initialCtx && errors.Is(err, context.DeadlineExceeded) {
					sendErrFrame(ctx, c, "timeout")
				}
			}
			return
		}
		switch f.Type {
		case proto.FrameTypeRoute:
			inner, err := auth.VerifyFrame(apiKey, f.Payload)
			if err != nil {
				sendErrFrame(ctx, c, "bad_mac")
				_ = aud.Append(map[string]any{"event": "mac_failed", "agent": h.Name, "target": h.TargetDaemon})
				return
			}
			// The initial deadline limits idle admissions. Tool calls can run
			// as long as the peers remain connected and their own budgets allow.
			if readCtx == initialCtx {
				stopInitial()
				readCtx = bridgeCtx
			}
			_ = aud.Append(map[string]any{"event": "route", "agent": h.Name, "target": h.TargetDaemon, "bytes": len(f.Payload)})
			if err := proxy.conn.Send(bridgeCtx, proto.Frame{Type: proto.FrameTypeRoute, Payload: inner}); err != nil {
				proxy.Close()
				sendErrFrame(ctx, c, "daemon_send_failed")
				return
			}
		case proto.FrameTypeNoiseInit, proto.FrameTypeNoiseRekey:
			_ = aud.Append(map[string]any{"event": "noise_relay", "agent": h.Name, "target": h.TargetDaemon, "frame_type": f.Type, "bytes": len(f.Payload)})
			if err := proxy.conn.Send(bridgeCtx, f); err != nil {
				proxy.Close()
				sendErrFrame(ctx, c, "daemon_send_failed")
				return
			}
		default:
			// ignore stray frames silently
		}
	}
}

func sendErrFrame(parent context.Context, c connIO, code string) {
	sendCtx, cancel := context.WithTimeout(parent, relayErrorTimeout)
	defer cancel()
	_ = c.Send(sendCtx, errFrame(code))
}

func errFrame(code string) proto.Frame {
	return proto.Frame{Type: proto.FrameTypeError, Payload: errcode.EncodeFramePayload(code, "")}
}

func contains(xs []string, x string) bool {
	for _, s := range xs {
		if s == x {
			return true
		}
	}
	return false
}
