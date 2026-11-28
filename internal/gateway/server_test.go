package gateway

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/audit"
	"github.com/pw0rld/agbridge/internal/auth"
	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/errcode"
	"github.com/pw0rld/agbridge/internal/handshake"
	"github.com/pw0rld/agbridge/internal/proto"
	"github.com/pw0rld/agbridge/internal/transport"
	"github.com/pw0rld/agbridge/internal/transport/testcerts"
	"github.com/pw0rld/agbridge/internal/transport/wss"
)

func errCodeOf(f proto.Frame) string {
	code, _ := errcode.DecodeFramePayload(f.Payload)
	return code
}

func newTestConfig(t *testing.T) *config.GatewayConfig {
	t.Helper()
	auditP := filepath.Join(t.TempDir(), "audit.jsonl")
	return &config.GatewayConfig{
		Listen:    "127.0.0.1:0",
		AuditPath: auditP,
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
}

func sendHello(t *testing.T, ctx context.Context, c *wss.Conn, h handshake.Hello) {
	t.Helper()
	payload, err := h.Encode()
	if err != nil {
		t.Fatalf("hello encode: %v", err)
	}
	if err := c.Send(ctx, proto.Frame{Type: proto.FrameTypeHello, Payload: payload}); err != nil {
		t.Fatalf("hello send: %v", err)
	}
}

func TestHandshakeBridgeRejectsOfflineDaemonBeforeAck(t *testing.T) {
	srvCfg, cliCfg := testcerts.MustGenerate(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w, err := audit.Open(filepath.Join(t.TempDir(), "a.jsonl"))
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	defer w.Close()
	cfg := newTestConfig(t)
	inst, err := Run(ctx, srvCfg, cfg, w)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	u := url.URL{Scheme: "wss", Host: inst.Addr.String(), Path: "/"}
	c, err := wss.Dial(ctx, u.String(), transport.Credentials{}, cliCfg)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	sendHello(t, ctx, c, handshake.Hello{Role: "bridge", Name: "claude-laptop", Secret: "api-key-1", TargetDaemon: "lab01"})
	deadline, dcancel := context.WithTimeout(ctx, 2*time.Second)
	defer dcancel()
	ack, err := c.Recv(deadline)
	if err != nil {
		t.Fatalf("recv: %v", err)
	}
	if ack.Type != proto.FrameTypeError || errCodeOf(ack) != "daemon_offline" {
		t.Errorf("got %+v, want daemon_offline", ack)
	}
}

func TestHandshakeBridgeBadSecret(t *testing.T) {
	srvCfg, cliCfg := testcerts.MustGenerate(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w, err := audit.Open(filepath.Join(t.TempDir(), "a.jsonl"))
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	defer w.Close()
	cfg := newTestConfig(t)
	inst, err := Run(ctx, srvCfg, cfg, w)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	u := url.URL{Scheme: "wss", Host: inst.Addr.String(), Path: "/"}
	c, err := wss.Dial(ctx, u.String(), transport.Credentials{}, cliCfg)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	sendHello(t, ctx, c, handshake.Hello{Role: "bridge", Name: "claude-laptop", Secret: "WRONG", TargetDaemon: "lab01"})
	deadline, dcancel := context.WithTimeout(ctx, 2*time.Second)
	defer dcancel()
	f, err := c.Recv(deadline)
	if err != nil {
		t.Fatalf("recv: %v", err)
	}
	if f.Type != proto.FrameTypeError {
		t.Errorf("got %v, want Error", f.Type)
	}
}

func dialPeer(t *testing.T, ctx context.Context, url string, tlsCfg *tls.Config, h handshake.Hello) (*wss.Conn, proto.Frame) {
	t.Helper()
	conn, err := wss.Dial(ctx, url, transport.Credentials{}, tlsCfg)
	if err != nil {
		t.Fatalf("dial %s: %v", h.Name, err)
	}
	t.Cleanup(func() { conn.Close() })
	sendHello(t, ctx, conn, h)
	return conn, recvFrame(t, ctx, conn)
}

func recvFrame(t *testing.T, ctx context.Context, conn *wss.Conn) proto.Frame {
	t.Helper()
	frame, err := conn.Recv(ctx)
	if err != nil {
		t.Fatalf("receive frame: %v", err)
	}
	return frame
}

func leaseTestGateway(t *testing.T) (context.Context, string, *tls.Config) {
	t.Helper()
	srvCfg, cliCfg := testcerts.MustGenerate(t)
	cfg := newTestConfig(t)
	cfg.Agents = append(cfg.Agents, config.AgentEntry{
		Name: "other", APIKeyHash: "sha256:" + auth.SHA256Hex([]byte("api-key-2")),
		AllowedDaemons: []string{"lab01"},
	})
	cfg.Agents[0].AllowedDaemons = append(cfg.Agents[0].AllowedDaemons, "lab02")
	cfg.Daemons = append(cfg.Daemons, config.DaemonEntry{
		Name: "lab02", TokenHash: "sha256:" + auth.SHA256Hex([]byte("daemon-tok-2")),
	})
	w, err := audit.Open(cfg.AuditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	inst, err := Run(ctx, srvCfg, cfg, w)
	if err != nil {
		t.Fatal(err)
	}
	u := (&url.URL{Scheme: "wss", Host: inst.Addr.String(), Path: "/"}).String()
	return ctx, u, cliCfg
}

func TestBridgeLeaseRetainedUntilDaemonAcknowledgesEnd(t *testing.T) {
	ctx, u, tlsCfg := leaseTestGateway(t)
	daemon, ack := dialPeer(t, ctx, u, tlsCfg, handshake.Hello{
		Role: "daemon", Name: "lab01", Secret: "daemon-tok-1", SessionLifecycle: true,
	})
	if ack.Type != proto.FrameTypeHelloAck || string(ack.Payload) != handshake.SessionLifecycleV1 {
		t.Fatalf("daemon hello ack: %+v", ack)
	}

	first := handshake.Hello{Role: "bridge", Name: "claude-laptop", Secret: "api-key-1", TargetDaemon: "lab01"}
	second := handshake.Hello{Role: "bridge", Name: "other", Secret: "api-key-2", TargetDaemon: "lab01"}
	bridge, ack := dialPeer(t, ctx, u, tlsCfg, first)
	if ack.Type != proto.FrameTypeHelloAck {
		t.Fatalf("bridge hello ack: %+v", ack)
	}
	start := recvFrame(t, ctx, daemon)
	if start.Type != proto.FrameTypeSessionStart || start.ReqID == "" {
		t.Fatalf("session start: %+v", start)
	}

	for _, hello := range []handshake.Hello{first, second} {
		_, busy := dialPeer(t, ctx, u, tlsCfg, hello)
		if busy.Type != proto.FrameTypeError || errCodeOf(busy) != "daemon_busy" {
			t.Fatalf("parallel session for %s: %+v", hello.Name, busy)
		}
	}
	if err := bridge.Close(); err != nil {
		t.Fatal(err)
	}
	end := recvFrame(t, ctx, daemon)
	if end.Type != proto.FrameTypeSessionEnd || end.ReqID != start.ReqID {
		t.Fatalf("session end: %+v", end)
	}
	if err := daemon.Send(ctx, proto.Frame{Type: proto.FrameTypeSessionEndAck, ReqID: "unrelated"}); err != nil {
		t.Fatal(err)
	}
	_, busy := dialPeer(t, ctx, u, tlsCfg, second)
	if busy.Type != proto.FrameTypeError || errCodeOf(busy) != "daemon_busy" {
		t.Fatalf("session must remain busy until matching ack: %+v", busy)
	}
	if err := daemon.Send(ctx, proto.Frame{Type: proto.FrameTypeSessionEndAck, ReqID: start.ReqID}); err != nil {
		t.Fatal(err)
	}
	for {
		_, ack = dialPeer(t, ctx, u, tlsCfg, second)
		if ack.Type == proto.FrameTypeHelloAck {
			break
		}
		if ack.Type != proto.FrameTypeError || errCodeOf(ack) != "daemon_busy" {
			t.Fatalf("unexpected bridge ack: %+v", ack)
		}
		time.Sleep(time.Millisecond)
	}
	next := recvFrame(t, ctx, daemon)
	if next.Type != proto.FrameTypeSessionStart || next.ReqID == start.ReqID {
		t.Fatalf("next session start: %+v", next)
	}
}

func TestLegacyDaemonConnectionClosesAfterBridge(t *testing.T) {
	ctx, u, tlsCfg := leaseTestGateway(t)
	daemon, ack := dialPeer(t, ctx, u, tlsCfg, handshake.Hello{
		Role: "daemon", Name: "lab01", Secret: "daemon-tok-1",
	})
	if ack.Type != proto.FrameTypeHelloAck || len(ack.Payload) != 0 {
		t.Fatalf("legacy daemon got an extended acknowledgement: %+v", ack)
	}
	bridgeHello := handshake.Hello{
		Role: "bridge", Name: "claude-laptop", Secret: "api-key-1", TargetDaemon: "lab01",
	}
	bridge, ack := dialPeer(t, ctx, u, tlsCfg, bridgeHello)
	if ack.Type != proto.FrameTypeHelloAck {
		t.Fatalf("bridge hello ack: %+v", ack)
	}
	if err := bridge.Close(); err != nil {
		t.Fatal(err)
	}
	if f, err := daemon.Recv(ctx); err == nil || ctx.Err() != nil {
		t.Fatalf("legacy daemon should disconnect without lifecycle frames: %+v, %v", f, err)
	}
	_, ack = dialPeer(t, ctx, u, tlsCfg, bridgeHello)
	if ack.Type != proto.FrameTypeError || errCodeOf(ack) != "daemon_offline" {
		t.Fatalf("expected fresh daemon connection before next bridge: %+v", ack)
	}
}

func TestDaemonDisconnectSignalsBridge(t *testing.T) {
	ctx, u, tlsCfg := leaseTestGateway(t)
	daemon, ack := dialPeer(t, ctx, u, tlsCfg, handshake.Hello{
		Role: "daemon", Name: "lab01", Secret: "daemon-tok-1",
	})
	if ack.Type != proto.FrameTypeHelloAck {
		t.Fatalf("daemon hello ack: %+v", ack)
	}
	bridge, ack := dialPeer(t, ctx, u, tlsCfg, handshake.Hello{
		Role: "bridge", Name: "claude-laptop", Secret: "api-key-1", TargetDaemon: "lab01",
	})
	if ack.Type != proto.FrameTypeHelloAck {
		t.Fatalf("bridge hello ack: %+v", ack)
	}
	if err := daemon.Close(); err != nil {
		t.Fatal(err)
	}
	terminal := recvFrame(t, ctx, bridge)
	if terminal.Type != proto.FrameTypeError || errCodeOf(terminal) != "daemon_recv_failed" {
		t.Fatalf("expected daemon disconnect error, got %+v", terminal)
	}
}

func TestBridgeIdentityCanUseDifferentDaemons(t *testing.T) {
	ctx, u, tlsCfg := leaseTestGateway(t)
	for _, daemon := range []handshake.Hello{
		{Role: "daemon", Name: "lab01", Secret: "daemon-tok-1"},
		{Role: "daemon", Name: "lab02", Secret: "daemon-tok-2"},
	} {
		if _, ack := dialPeer(t, ctx, u, tlsCfg, daemon); ack.Type != proto.FrameTypeHelloAck {
			t.Fatalf("daemon hello ack: %+v", ack)
		}
	}
	for _, target := range []string{"lab01", "lab02"} {
		_, ack := dialPeer(t, ctx, u, tlsCfg, handshake.Hello{
			Role: "bridge", Name: "claude-laptop", Secret: "api-key-1", TargetDaemon: target,
		})
		if ack.Type != proto.FrameTypeHelloAck {
			t.Fatalf("bridge hello ack for %s: %+v", target, ack)
		}
	}
}

// TestAuditEmitsConnCloseOnDaemonDisconnect verifies the audit log is
// a complete connect/disconnect ledger: every auth_ok must be paired
// with a conn_close on the same name. Without this, downstream
// consumers (operators, dashboards) can't tell when a device went
// offline without polling.
func TestAuditEmitsConnCloseOnDaemonDisconnect(t *testing.T) {
	srvCfg, cliCfg := testcerts.MustGenerate(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	w, err := audit.Open(auditPath)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	defer w.Close()
	cfg := newTestConfig(t)
	inst, err := Run(ctx, srvCfg, cfg, w)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	u := url.URL{Scheme: "wss", Host: inst.Addr.String(), Path: "/"}
	daemonConn, err := wss.Dial(ctx, u.String(), transport.Credentials{}, cliCfg)
	if err != nil {
		t.Fatalf("daemon dial: %v", err)
	}
	sendHello(t, ctx, daemonConn, handshake.Hello{Role: "daemon", Name: "lab01", Secret: "daemon-tok-1"})
	if ack, err := daemonConn.Recv(ctx); err != nil || ack.Type != proto.FrameTypeHelloAck {
		t.Fatalf("daemon hello ack: %v %v", err, ack.Type)
	}
	// Drop the daemon conn — the server-side handleDaemon read loop
	// returns and the deferred conn_close should fire.
	daemonConn.Close()
	// Defer runs asynchronously on the server side; give it a moment.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if auditContains(t, auditPath, "conn_close", "lab01") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !auditContains(t, auditPath, "auth_ok", "lab01") {
		t.Errorf("audit missing auth_ok for lab01")
	}
	if !auditContains(t, auditPath, "conn_close", "lab01") {
		t.Errorf("audit missing conn_close for lab01 after disconnect")
	}
}

// auditContains scans the audit JSONL file for a line whose event
// field matches `ev` and whose name field matches `name`. Returns
// false on any read/parse error — the test fails through the
// assert site, not here.
func auditContains(t *testing.T, path, ev, name string) bool {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		if rec["event"] == ev && rec["name"] == name {
			return true
		}
	}
	return false
}

// auditEventBytes scans the audit JSONL file for the first record whose
// event field matches `ev` and returns its "bytes" field. Returns
// (0, false) when no such record carries a numeric bytes field — which
// is exactly the "No byte metadata yet" condition the dashboard renders.
func auditEventBytes(t *testing.T, path, ev string) (int64, bool) {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		if rec["event"] != ev {
			continue
		}
		if n, ok := rec["bytes"].(float64); ok {
			return int64(n), true
		}
	}
	return 0, false
}

// TestAuditRouteRecordsBytes verifies the gateway records the relayed
// frame size on route audit events. The cloud dashboard derives its
// Traffic figure from this field; without it usage shows a permanent
// "No byte metadata yet / 0 B". It is the gateway's only honest traffic
// signal — frames are E2E encrypted, so size is all it can see.
func TestAuditRouteRecordsBytes(t *testing.T) {
	srvCfg, cliCfg := testcerts.MustGenerate(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	w, err := audit.Open(auditPath)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	defer w.Close()
	cfg := newTestConfig(t)
	inst, err := Run(ctx, srvCfg, cfg, w)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	u := url.URL{Scheme: "wss", Host: inst.Addr.String(), Path: "/"}

	daemonConn, err := wss.Dial(ctx, u.String(), transport.Credentials{}, cliCfg)
	if err != nil {
		t.Fatalf("daemon dial: %v", err)
	}
	defer daemonConn.Close()
	sendHello(t, ctx, daemonConn, handshake.Hello{Role: "daemon", Name: "lab01", Secret: "daemon-tok-1"})
	if ack, err := daemonConn.Recv(ctx); err != nil || ack.Type != proto.FrameTypeHelloAck {
		t.Fatalf("daemon hello ack: %v %v", err, ack.Type)
	}
	// Drain whatever the daemon receives so handleBridge completes its send.
	go func() { _, _ = daemonConn.Recv(ctx) }()

	bridgeConn, err := wss.Dial(ctx, u.String(), transport.Credentials{}, cliCfg)
	if err != nil {
		t.Fatalf("bridge dial: %v", err)
	}
	defer bridgeConn.Close()
	sendHello(t, ctx, bridgeConn, handshake.Hello{Role: "bridge", Name: "claude-laptop", Secret: "api-key-1", TargetDaemon: "lab01"})
	if ack, err := bridgeConn.Recv(ctx); err != nil || ack.Type != proto.FrameTypeHelloAck {
		t.Fatalf("bridge hello ack: %v %v", err, ack.Type)
	}
	innerPing, _ := proto.Frame{Type: proto.FrameTypePing, ReqID: "r10"}.Encode()
	signed := auth.SignFrame([]byte("api-key-1"), innerPing)
	if err := bridgeConn.Send(ctx, proto.Frame{Type: proto.FrameTypeRoute, Payload: signed}); err != nil {
		t.Fatalf("bridge send route: %v", err)
	}

	// The route audit record is written before the frame is forwarded; poll
	// until it lands, then assert it carries a positive byte count.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if n, ok := auditEventBytes(t, auditPath, "route"); ok {
			if n <= 0 {
				t.Fatalf("route audit bytes = %d, want > 0", n)
			}
			if int64(len(signed)) != n {
				t.Errorf("route audit bytes = %d, want frame size %d", n, len(signed))
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("route audit record never carried a bytes field")
}

func TestBridgePingRoutesToDaemon(t *testing.T) {
	srvCfg, cliCfg := testcerts.MustGenerate(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w, err := audit.Open(filepath.Join(t.TempDir(), "a.jsonl"))
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	defer w.Close()
	cfg := newTestConfig(t)
	inst, err := Run(ctx, srvCfg, cfg, w)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	u := url.URL{Scheme: "wss", Host: inst.Addr.String(), Path: "/"}

	// daemon side
	daemonConn, err := wss.Dial(ctx, u.String(), transport.Credentials{}, cliCfg)
	if err != nil {
		t.Fatalf("daemon dial: %v", err)
	}
	defer daemonConn.Close()
	sendHello(t, ctx, daemonConn, handshake.Hello{Role: "daemon", Name: "lab01", Secret: "daemon-tok-1"})
	if ack, err := daemonConn.Recv(ctx); err != nil || ack.Type != proto.FrameTypeHelloAck {
		t.Fatalf("daemon hello ack: %v %v", err, ack.Type)
	}

	// daemon goroutine: read Route frames and reply Pong on Ping
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		f, err := daemonConn.Recv(ctx)
		if err != nil || f.Type != proto.FrameTypeRoute {
			t.Errorf("daemon recv: %v %v", err, f.Type)
			return
		}
		inner, err := proto.Decode(f.Payload)
		if err != nil {
			t.Errorf("daemon inner decode: %v", err)
			return
		}
		if inner.Type != proto.FrameTypePing {
			t.Errorf("daemon got %v inside route, want Ping", inner.Type)
			return
		}
		pong, _ := proto.Frame{Type: proto.FrameTypePong, ReqID: inner.ReqID}.Encode()
		_ = daemonConn.Send(ctx, proto.Frame{Type: proto.FrameTypeRoute, Payload: pong})
	}()

	// bridge side
	bridgeConn, err := wss.Dial(ctx, u.String(), transport.Credentials{}, cliCfg)
	if err != nil {
		t.Fatalf("bridge dial: %v", err)
	}
	defer bridgeConn.Close()
	sendHello(t, ctx, bridgeConn, handshake.Hello{Role: "bridge", Name: "claude-laptop", Secret: "api-key-1", TargetDaemon: "lab01"})
	if ack, err := bridgeConn.Recv(ctx); err != nil || ack.Type != proto.FrameTypeHelloAck {
		t.Fatalf("bridge hello ack: %v %v", err, ack.Type)
	}
	innerPing, _ := proto.Frame{Type: proto.FrameTypePing, ReqID: "r10"}.Encode()
	signed := auth.SignFrame([]byte("api-key-1"), innerPing)
	if err := bridgeConn.Send(ctx, proto.Frame{Type: proto.FrameTypeRoute, Payload: signed}); err != nil {
		t.Fatalf("bridge send route: %v", err)
	}
	deadline, dcancel := context.WithTimeout(ctx, 2*time.Second)
	defer dcancel()
	resp, err := bridgeConn.Recv(deadline)
	if err != nil {
		t.Fatalf("bridge recv: %v", err)
	}
	if resp.Type != proto.FrameTypeRoute {
		t.Fatalf("bridge got %v, want Route", resp.Type)
	}
	inner, err := proto.Decode(resp.Payload)
	if err != nil {
		t.Fatalf("decode inner: %v", err)
	}
	if inner.Type != proto.FrameTypePong || inner.ReqID != "r10" {
		t.Errorf("inner: %+v", inner)
	}
	wg.Wait()
}

func TestHealthyDaemonRejectsDuplicate(t *testing.T) {
	ctx, u, tlsCfg := leaseTestGateway(t)
	d1, ack := dialPeer(t, ctx, u, tlsCfg, handshake.Hello{
		Role: "daemon", Name: "lab01", Secret: "daemon-tok-1", SessionLifecycle: true,
	})
	if ack.Type != proto.FrameTypeHelloAck {
		t.Fatalf("d1 ack: %+v", ack)
	}
	// Keep d1's WebSocket reader active so it auto-replies Pong to gateway probe.
	d1Ctx, d1Cancel := context.WithCancel(ctx)
	defer d1Cancel()
	go func() {
		for {
			if _, err := d1.Recv(d1Ctx); err != nil {
				return
			}
		}
	}()

	_, dup := dialPeer(t, ctx, u, tlsCfg, handshake.Hello{
		Role: "daemon", Name: "lab01", Secret: "daemon-tok-1", SessionLifecycle: true,
	})
	if dup.Type != proto.FrameTypeError || errCodeOf(dup) != "duplicate_daemon" {
		t.Fatalf("expected duplicate_daemon when existing daemon is healthy, got %+v (%s)", dup, string(dup.Payload))
	}
}

func TestZombieDaemonSupersededOnReconnectFailsInFlightBridgeFast(t *testing.T) {
	oldProbe := daemonProbeTimeout
	daemonProbeTimeout = 100 * time.Millisecond
	t.Cleanup(func() { daemonProbeTimeout = oldProbe })

	ctx, u, tlsCfg := leaseTestGateway(t)
	zombieDaemon, ack := dialPeer(t, ctx, u, tlsCfg, handshake.Hello{
		Role: "daemon", Name: "lab01", Secret: "daemon-tok-1", SessionLifecycle: true,
	})
	if ack.Type != proto.FrameTypeHelloAck {
		t.Fatalf("zombie daemon ack: %+v", ack)
	}

	// Connect bridge1 to zombieDaemon, consume SessionStart, then stop reading
	// on zombieDaemon altogether to simulate a silent network drop / NAT blackhole.
	bridge1, bAck := dialPeer(t, ctx, u, tlsCfg, handshake.Hello{
		Role: "bridge", Name: "claude-laptop", Secret: "api-key-1", TargetDaemon: "lab01",
	})
	if bAck.Type != proto.FrameTypeHelloAck {
		t.Fatalf("bridge1 ack: %+v", bAck)
	}
	if start := recvFrame(t, ctx, zombieDaemon); start.Type != proto.FrameTypeSessionStart {
		t.Fatalf("expected SessionStart, got %+v", start)
	}

	// Legitimate daemon reconnects on a new socket; gateway probes zombieDaemon,
	// times out in ~100ms, supersedes it, and wakes up bridge1 immediately!
	t0 := time.Now()
	freshDaemon, fAck := dialPeer(t, ctx, u, tlsCfg, handshake.Hello{
		Role: "daemon", Name: "lab01", Secret: "daemon-tok-1", SessionLifecycle: true,
	})
	if fAck.Type != proto.FrameTypeHelloAck {
		t.Fatalf("expected zombie daemon to be superseded, got %+v (%s)", fAck, string(fAck.Payload))
	}
	if elapsed := time.Since(t0); elapsed > 2*time.Second {
		t.Fatalf("superseding took %v, expected <= 1s", elapsed)
	}

	// Stuck bridge1 must fail fast with daemon_recv_failed instead of waiting for --timeout.
	term := recvFrame(t, ctx, bridge1)
	if term.Type != proto.FrameTypeError || errCodeOf(term) != "daemon_recv_failed" {
		t.Fatalf("expected bridge1 to receive daemon_recv_failed, got %+v", term)
	}

	// Fresh daemon must immediately serve a new bridge session cleanly.
	go func() {
		f, err := freshDaemon.Recv(ctx)
		if err == nil && f.Type == proto.FrameTypeSessionStart {
			// ready
		}
	}()
	_, b2Ack := dialPeer(t, ctx, u, tlsCfg, handshake.Hello{
		Role: "bridge", Name: "other", Secret: "api-key-2", TargetDaemon: "lab01",
	})
	if b2Ack.Type != proto.FrameTypeHelloAck {
		t.Fatalf("bridge2 after supersede failed: %+v (%s)", b2Ack, string(b2Ack.Payload))
	}
}

func TestBridgeStatusOnlyProbeBypassesBusyLeaseAndOffline(t *testing.T) {
	ctx, u, tlsCfg := leaseTestGateway(t)

	// 1. Daemon offline -> StatusOnly still returns HelloAck with Online=false (no route_failed).
	_, offAck := dialPeer(t, ctx, u, tlsCfg, handshake.Hello{
		Role: "bridge", Name: "claude-laptop", Secret: "api-key-1", TargetDaemon: "lab01", StatusOnly: true,
	})
	if offAck.Type != proto.FrameTypeHelloAck {
		t.Fatalf("offline StatusOnly ack: %+v", offAck)
	}
	var info handshake.StatusInfo
	if err := json.Unmarshal(offAck.Payload, &info); err != nil {
		t.Fatal(err)
	}
	if info.Online || info.Busy {
		t.Fatalf("expected offline StatusInfo, got %+v", info)
	}

	// 2. Daemon online and idle -> Online=true, Busy=false.
	daemon, _ := dialPeer(t, ctx, u, tlsCfg, handshake.Hello{
		Role: "daemon", Name: "lab01", Secret: "daemon-tok-1", SessionLifecycle: true,
	})
	_, idleAck := dialPeer(t, ctx, u, tlsCfg, handshake.Hello{
		Role: "bridge", Name: "claude-laptop", Secret: "api-key-1", TargetDaemon: "lab01", StatusOnly: true,
	})
	if err := json.Unmarshal(idleAck.Payload, &info); err != nil {
		t.Fatal(err)
	}
	if !info.Online || info.Busy {
		t.Fatalf("expected online+idle StatusInfo, got %+v", info)
	}

	// 3. Another bridge holds the exclusive lease -> StatusOnly STILL succeeds with Busy=true (no daemon_busy error!).
	activeBridge, bAck := dialPeer(t, ctx, u, tlsCfg, handshake.Hello{
		Role: "bridge", Name: "claude-laptop", Secret: "api-key-1", TargetDaemon: "lab01",
	})
	if bAck.Type != proto.FrameTypeHelloAck {
		t.Fatalf("active bridge ack: %+v", bAck)
	}
	defer activeBridge.Close()
	_ = recvFrame(t, ctx, daemon) // SessionStart

	_, busyAck := dialPeer(t, ctx, u, tlsCfg, handshake.Hello{
		Role: "bridge", Name: "other", Secret: "api-key-2", TargetDaemon: "lab01", StatusOnly: true,
	})
	if busyAck.Type != proto.FrameTypeHelloAck {
		t.Fatalf("expected HelloAck for StatusOnly while busy, got %+v (%s)", busyAck, string(busyAck.Payload))
	}
	if err := json.Unmarshal(busyAck.Payload, &info); err != nil {
		t.Fatal(err)
	}
	if !info.Online || !info.Busy {
		t.Fatalf("expected online+busy StatusInfo, got %+v", info)
	}
}

func TestInstanceWaitDrainsConnCloseBeforeAuditClose(t *testing.T) {
	srvCfg, cliCfg := testcerts.MustGenerate(t)
	ctx, cancel := context.WithCancel(context.Background())
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	aud, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg := newTestConfig(t)
	inst, err := Run(ctx, srvCfg, cfg, aud)
	if err != nil {
		t.Fatal(err)
	}
	u := (&url.URL{Scheme: "wss", Host: inst.Addr.String(), Path: "/"}).String()
	daemonConn, err := wss.Dial(ctx, u, transport.Credentials{}, cliCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer daemonConn.Close()
	sendHello(t, ctx, daemonConn, handshake.Hello{Role: "daemon", Name: "lab01", Secret: "daemon-tok-1"})
	if ack, err := daemonConn.Recv(ctx); err != nil || ack.Type != proto.FrameTypeHelloAck {
		t.Fatalf("daemon ack: %v %+v", err, ack)
	}

	// Shut down gateway: cancel ctx, Close listener, Wait for active conns, THEN close audit.
	cancel()
	_ = inst.Close()
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer waitCancel()
	if err := inst.Wait(waitCtx); err != nil {
		t.Fatalf("inst.Wait: %v", err)
	}
	if err := aud.Close(); err != nil {
		t.Fatalf("aud.Close: %v", err)
	}
	if !auditContains(t, auditPath, "conn_close", "lab01") {
		t.Fatal("expected conn_close audit record to be flushed before Wait returned")
	}
}
