package daemon

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/bgproto"
	"github.com/pw0rld/agbridge/internal/capabilities"
	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/dialer"
	"github.com/pw0rld/agbridge/internal/e2e"
	"github.com/pw0rld/agbridge/internal/errcode"
	"github.com/pw0rld/agbridge/internal/execproto"
	"github.com/pw0rld/agbridge/internal/fileproto"
	"github.com/pw0rld/agbridge/internal/proto"
	"github.com/pw0rld/agbridge/internal/state"
	"github.com/pw0rld/agbridge/internal/streamproto"
	"github.com/pw0rld/agbridge/internal/tools"
	"github.com/pw0rld/agbridge/internal/transport"
	"github.com/pw0rld/agbridge/internal/transport/testcerts"
	"github.com/pw0rld/agbridge/internal/transport/wss"
)

func TestEffectiveDefaultWorkingDir(t *testing.T) {
	if got := EffectiveDefaultWorkingDir(&config.DaemonConfig{DefaultWorkingDir: "/srv/work"}); got != "/srv/work" {
		t.Fatalf("configured: got %q, want /srv/work", got)
	}
	home, _ := os.UserHomeDir()
	if got := EffectiveDefaultWorkingDir(&config.DaemonConfig{}); got != home {
		t.Fatalf("fallback: got %q, want %q", got, home)
	}
}

func TestLoadConfigPrecedenceAndDefault(t *testing.T) {
	defaultDir := t.TempDir()
	explicitDir := t.TempDir()
	yamlDir := t.TempDir()

	writeState := func(dir, name string) {
		t.Helper()
		st := &state.DaemonState{
			Version:    1,
			DeviceID:   "dev-" + name,
			DaemonName: name,
			APIKey:     "secret-" + name,
			Gateway: state.GatewayRef{
				URL:     "wss://gw.example.com/",
				TLSMode: "webpki",
			},
			E2EMode:    "disabled",
			EnrolledAt: time.Now(),
		}
		if err := state.SaveDaemon(filepath.Join(dir, "state.json"), st); err != nil {
			t.Fatalf("SaveDaemon: %v", err)
		}
	}
	writeState(defaultDir, "from-default")
	writeState(explicitDir, "from-explicit")

	yamlPath := filepath.Join(yamlDir, "daemon.yaml")
	yamlContent := strings.Join([]string{
		`gateway_url: "wss://gw.example.com/"`,
		`daemon_name: "from-yaml"`,
		`registration_token: "tok-yaml"`,
		`gateway_tls_mode: "webpki"`,
		`e2e_mode: "disabled"`,
	}, "\n") + "\n"
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Neither --config nor --state-dir -> falls back to defaultStateDir.
	cfg, err := LoadConfig("", "", defaultDir)
	if err != nil || cfg.DaemonName != "from-default" {
		t.Fatalf("default stateDir failed: cfg=%+v err=%v", cfg, err)
	}

	// 2. --config without --state-dir -> loads YAML even if defaultDir has state.json (or doesn't exist).
	cfg, err = LoadConfig(yamlPath, "", filepath.Join(t.TempDir(), "nonexistent"))
	if err != nil || cfg.DaemonName != "from-yaml" {
		t.Fatalf("yaml config failed: cfg=%+v err=%v", cfg, err)
	}

	// 3. Explicit --state-dir wins over defaultStateDir and --config.
	cfg, err = LoadConfig(yamlPath, explicitDir, defaultDir)
	if err != nil || cfg.DaemonName != "from-explicit" {
		t.Fatalf("explicit stateDir failed: cfg=%+v err=%v", cfg, err)
	}
}

func TestWarnInsecureConfig(t *testing.T) {
	cases := []struct {
		name     string
		cfg      *config.DaemonConfig
		wantWarn bool
	}{
		{
			name:     "exec_enabled_with_optional_warns",
			cfg:      &config.DaemonConfig{DaemonName: "lab", ExecEnabled: true, E2EMode: "optional"},
			wantWarn: true,
		},
		{
			name:     "exec_enabled_with_disabled_warns",
			cfg:      &config.DaemonConfig{DaemonName: "lab", ExecEnabled: true, E2EMode: "disabled"},
			wantWarn: true,
		},
		{
			name:     "exec_enabled_with_required_silent",
			cfg:      &config.DaemonConfig{DaemonName: "lab", ExecEnabled: true, E2EMode: "required"},
			wantWarn: false,
		},
		{
			name:     "exec_disabled_with_optional_silent",
			cfg:      &config.DaemonConfig{DaemonName: "lab", ExecEnabled: false, E2EMode: "optional"},
			wantWarn: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&buf, nil))
			WarnInsecureConfig(tc.cfg, logger)
			got := buf.String()
			if tc.wantWarn {
				if !strings.Contains(got, "[SECURITY WARNING]") || !strings.Contains(got, "exec_enabled=true") {
					t.Fatalf("expected [SECURITY WARNING] log, got: %q", got)
				}
			} else if got != "" {
				t.Fatalf("expected no warning, got: %q", got)
			}
		})
	}
}

func TestErrorFramesUseStructuredPayload(t *testing.T) {
	var sent []proto.Frame
	var mu sync.Mutex
	s := newStateWithOptions(context.Background(), &config.DaemonConfig{ExecEnabled: false}, nil, SessionOptions{
		Stderr: io.Discard,
		SendOverride: func(_ context.Context, inner proto.Frame) error {
			mu.Lock()
			sent = append(sent, inner)
			mu.Unlock()
			return nil
		},
	})

	// 1. NoiseInit with E2E disabled returns structured JSON FramePayload.
	resp, ok := s.prepareNoise(proto.Frame{Type: proto.FrameTypeNoiseInit, ReqID: "0102030405060708"})
	if ok || resp.Type != proto.FrameTypeError {
		t.Fatalf("expected NoiseInit error, got ok=%v resp=%+v", ok, resp)
	}
	if len(resp.Payload) == 0 || resp.Payload[0] != '{' {
		t.Fatalf("expected JSON-encoded error payload, got raw %q", resp.Payload)
	}
	code, detail := errcode.DecodeFramePayload(resp.Payload)
	if code != "e2e_disabled" || detail == "" {
		t.Fatalf("expected e2e_disabled with detail, got code=%q detail=%q", code, detail)
	}

	// 2. Exec bad_payload uses structured JSON FramePayload.
	s.handleExec(context.Background(), proto.Frame{
		Type:    proto.FrameTypeExecRequest,
		ReqID:   "bad-exec",
		Payload: []byte("{invalid-json"),
	})
	mu.Lock()
	if len(sent) != 1 || sent[0].Type != proto.FrameTypeError || sent[0].Payload[0] != '{' {
		t.Fatalf("expected JSON FrameTypeError for bad exec payload, got %+v", sent)
	}
	c2, _ := errcode.DecodeFramePayload(sent[0].Payload)
	mu.Unlock()
	if c2 != "bad_payload" {
		t.Fatalf("expected bad_payload, got %q", c2)
	}

	// 3. Exec tool_forbidden when ExecEnabled=false also uses structured JSON FramePayload.
	validExec, _ := (execproto.ExecRequest{Cmd: "/bin/echo", Cwd: t.TempDir()}).Encode()
	s.handleExec(context.Background(), proto.Frame{
		Type:    proto.FrameTypeExecRequest,
		ReqID:   "forbidden-exec",
		Payload: validExec,
	})
	mu.Lock()
	if len(sent) != 2 || sent[1].Type != proto.FrameTypeError || sent[1].Payload[0] != '{' {
		t.Fatalf("expected JSON FrameTypeError for forbidden exec, got %+v", sent)
	}
	c3, d3 := errcode.DecodeFramePayload(sent[1].Payload)
	mu.Unlock()
	if c3 != "tool_forbidden" || !strings.Contains(d3, "exec disabled") {
		t.Fatalf("expected tool_forbidden with detail, got code=%q detail=%q", c3, d3)
	}
}

func TestCapabilitiesReturnsNonNilSlices(t *testing.T) {
	var got proto.Frame
	s := newStateWithOptions(context.Background(), &config.DaemonConfig{
		DaemonName:        "lab01",
		DefaultWorkingDir: "/tmp",
	}, nil, SessionOptions{
		Version: "v0.0.4-test",
		SendOverride: func(_ context.Context, inner proto.Frame) error {
			got = inner
			return nil
		},
	})
	s.handleCapabilities(context.Background(), proto.Frame{Type: proto.FrameTypeCapabilitiesRequest, ReqID: "c1"})
	if bytes.Contains(got.Payload, []byte(`"forbidden_ports":null`)) || bytes.Contains(got.Payload, []byte(`"env_allowlist":null`)) {
		t.Fatalf("capabilities serialized nil slice as null: %s", got.Payload)
	}
	caps, err := capabilities.Decode(got.Payload)
	if err != nil || caps.AgbridgeVersion != "v0.0.4-test" {
		t.Fatalf("capabilities decode: %+v, %v", caps, err)
	}
}

func TestFileChunkDeliveryStopsWhenConsumerExits(t *testing.T) {
	s := NewState(context.Background(), nil, nil, nil)
	slot := s.beginWrite(context.Background(), "write")
	if s.beginWrite(context.Background(), "write") != nil {
		t.Fatal("duplicate request replaced active slot")
	}
	payload, err := (fileproto.FileChunk{Data: []byte("chunk")}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	f := proto.Frame{Type: proto.FrameTypeFileChunk, ReqID: "write", Payload: payload}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for i := 0; i < cap(slot.inbound); i++ {
		s.deliverFileChunk(ctx, f)
	}
	delivered := make(chan struct{})
	go func() {
		s.deliverFileChunk(ctx, f)
		close(delivered)
	}()
	select {
	case <-delivered:
		t.Fatal("delivery did not apply backpressure")
	case <-time.After(10 * time.Millisecond):
	}
	s.endWrite("write", slot)
	select {
	case <-delivered:
	case <-time.After(time.Second):
		t.Fatal("delivery did not unblock when consumer exited")
	}
	if s.beginWrite(context.Background(), "write") == nil {
		t.Fatal("completed request still owns the slot")
	}
}

func TestFileChunkWaitHonorsIdleTimeout(t *testing.T) {
	slot := &writeSlot{inbound: make(chan fileproto.FileChunk), done: make(chan struct{})}
	if _, err := slot.nextChunk(context.Background(), time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want idle timeout", err)
	}
}

func TestFileChunkDeliveryAbortsStalledSlot(t *testing.T) {
	errCh := make(chan proto.Frame, 2)
	s := newStateWithOptions(context.Background(), nil, nil, SessionOptions{
		ChunkDeliverTimeout: 20 * time.Millisecond,
		SendOverride: func(_ context.Context, inner proto.Frame) error {
			if inner.Type == proto.FrameTypeError {
				errCh <- inner
			}
			return nil
		},
	})
	slot := s.beginWrite(context.Background(), "stalled-write")
	payload, _ := (fileproto.FileChunk{Data: []byte("chunk")}).Encode()
	f := proto.Frame{Type: proto.FrameTypeFileChunk, ReqID: "stalled-write", Payload: payload}

	for i := 0; i < cap(slot.inbound); i++ {
		s.deliverFileChunk(context.Background(), f)
	}

	start := time.Now()
	s.deliverFileChunk(context.Background(), f)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("deliverFileChunk blocked too long (%s)", elapsed)
	}
	if !slot.aborted.Load() {
		t.Fatal("expected stalled write slot to be marked aborted")
	}
	select {
	case <-slot.ctx.Done():
	default:
		t.Fatal("expected stalled write slot context to be cancelled")
	}
	select {
	case errFrame := <-errCh:
		code, _ := errcode.DecodeFramePayload(errFrame.Payload)
		if code != "write_stalled" {
			t.Fatalf("expected write_stalled error code, got %q", code)
		}
	case <-time.After(time.Second):
		t.Fatal("expected async FrameTypeError for stalled write")
	}
}

func TestPingReplyDoesNotBlockRecvLoopWhenSendBlocked(t *testing.T) {
	unblockSend := make(chan struct{})
	pongSent := make(chan proto.Frame, 1)
	s := newStateWithOptions(context.Background(), nil, nil, SessionOptions{
		SendOverride: func(_ context.Context, inner proto.Frame) error {
			<-unblockSend
			if inner.Type == proto.FrameTypePong {
				pongSent <- inner
			}
			return nil
		},
	})

	start := time.Now()
	s.dispatch(context.Background(), proto.Frame{Type: proto.FrameTypePing, ReqID: "p-1"})
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("dispatch(Ping) blocked caller for %s", elapsed)
	}

	close(unblockSend)
	select {
	case pong := <-pongSent:
		if pong.ReqID != "p-1" {
			t.Fatalf("unexpected pong ReqID %q", pong.ReqID)
		}
	case <-time.After(time.Second):
		t.Fatal("did not receive async Pong after send unblocked")
	}
}

func startDaemonTestSessionWithOpts(t *testing.T, cfg *config.DaemonConfig, opts SessionOptions) (func(proto.Frame), func() proto.Frame) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	t.Cleanup(cancel)
	srvTLS, cliTLS := testcerts.MustGenerate(t)
	listen, err := wss.Listen(ctx, "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listen.Close() })
	u := (&url.URL{Scheme: "wss", Host: listen.Addr().String(), Path: "/"}).String()
	daemonConn, err := wss.Dial(ctx, u, transport.Credentials{}, cliTLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = daemonConn.Close() })
	relay, err := listen.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relay.Close() })
	if cfg == nil {
		cfg = &config.DaemonConfig{}
	}
	go RunSessionWithOptions(ctx, daemonConn, cfg, opts)
	return func(frame proto.Frame) {
			t.Helper()
			if err := relay.Send(ctx, frame); err != nil {
				t.Fatal(err)
			}
		}, func() proto.Frame {
			t.Helper()
			frame, err := relay.Recv(ctx)
			if err != nil {
				t.Fatal(err)
			}
			return frame
		}
}

// TestStalledUploadAndStreamCannotDeadlockPingOrSessionEnd verifies S-7:
// flooding both a stalled file write slot and a wedged TCP port_forward stream
// beyond their buffer capacities must never block Ping->Pong or
// SessionEnd->SessionEndAck on the daemon's connection reader.
func TestStalledUploadAndStreamCannotDeadlockPingOrSessionEnd(t *testing.T) {
	// Start a TCP server that accepts connections with a tiny recv buffer and
	// NEVER reads from them, causing TCP writes in port_forward to block once
	// the kernel socket buffers fill.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var heldConnsMu sync.Mutex
	var heldConns []net.Conn
	t.Cleanup(func() {
		heldConnsMu.Lock()
		for _, c := range heldConns {
			_ = c.Close()
		}
		heldConnsMu.Unlock()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetReadBuffer(4096)
			}
			heldConnsMu.Lock()
			heldConns = append(heldConns, c)
			heldConnsMu.Unlock()
		}
	}()
	stalledPort := ln.Addr().(*net.TCPAddr).Port

	send, recv := startDaemonTestSessionWithOpts(t, &config.DaemonConfig{}, SessionOptions{
		Lifecycle:            true,
		ChunkDeliverTimeout:  25 * time.Millisecond,
		StreamDeliverTimeout: 25 * time.Millisecond,
		Stderr:               io.Discard,
	})

	send(proto.Frame{Type: proto.FrameTypeSessionStart, ReqID: "lease-hol"})

	// Open a stream to the non-reading TCP server.
	openPayload, _ := (streamproto.StreamOpen{
		StreamID:   "wedged-stream",
		RemoteHost: "127.0.0.1",
		RemotePort: stalledPort,
	}).Encode()
	openInner, _ := (proto.Frame{Type: proto.FrameTypeStreamOpen, ReqID: "wedged-stream", Payload: openPayload}).Encode()
	send(proto.Frame{Type: proto.FrameTypeRoute, Payload: openInner})

	// Wait for StreamAck(ok=true).
	ackWrap := recv()
	ackInner, err := proto.Decode(ackWrap.Payload)
	if err != nil || ackInner.Type != proto.FrameTypeStreamAck {
		t.Fatalf("expected StreamAck, got wrap=%+v inner=%+v err=%v", ackWrap, ackInner, err)
	}
	ack, _ := streamproto.DecodeStreamAck(ackInner.Payload)
	if !ack.Ok {
		t.Fatalf("expected StreamAck Ok=true, got %+v", ack)
	}

	// Flood StreamData (far exceeding kernel socket buffer + 128-slot channel).
	bigChunk := bytes.Repeat([]byte("S"), 64*1024)
	sdPayload, _ := (streamproto.StreamData{StreamID: "wedged-stream", Data: bigChunk}).Encode()
	sdInner, _ := (proto.Frame{Type: proto.FrameTypeStreamData, ReqID: "wedged-stream", Payload: sdPayload}).Encode()
	for i := 0; i < defaultStreamBufferCap+80; i++ {
		send(proto.Frame{Type: proto.FrameTypeRoute, Payload: sdInner})
	}

	// Verify FrameTypePing still receives FrameTypePong promptly!
	pingInner, _ := (proto.Frame{Type: proto.FrameTypePing, ReqID: "alive-check"}).Encode()
	send(proto.Frame{Type: proto.FrameTypeRoute, Payload: pingInner})

	sawPong := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !sawPong {
		f := recv()
		if f.Type == proto.FrameTypeRoute {
			inner, derr := proto.Decode(f.Payload)
			if derr == nil && inner.Type == proto.FrameTypePong && inner.ReqID == "alive-check" {
				sawPong = true
			}
		}
	}
	if !sawPong {
		t.Fatal("stalled stream prevented Pong response")
	}

	// Verify FrameTypeSessionEnd -> FrameTypeSessionEndAck completes cleanly without deadlock!
	send(proto.Frame{Type: proto.FrameTypeSessionEnd, ReqID: "lease-hol"})
	sawEndAck := false
	for time.Now().Before(deadline) && !sawEndAck {
		f := recv()
		if f.Type == proto.FrameTypeSessionEndAck && f.ReqID == "lease-hol" {
			sawEndAck = true
		}
	}
	if !sawEndAck {
		t.Fatal("SessionEnd deadlocked instead of returning SessionEndAck")
	}
}

func TestBgExecRequiresExecEnabledForAllActions(t *testing.T) {
	var lastResp bgproto.BgExecResponse
	s := newStateWithOptions(context.Background(), &config.DaemonConfig{ExecEnabled: false}, nil, SessionOptions{
		SendOverride: func(_ context.Context, inner proto.Frame) error {
			if inner.Type == proto.FrameTypeBgExecResponse {
				lastResp, _ = bgproto.DecodeBgExecResponse(inner.Payload)
			}
			return nil
		},
	})

	for _, action := range []string{"start", "status", "logs", "kill", "list"} {
		payload, _ := (bgproto.BgExecRequest{Action: action, ProcessID: "p_12345678", Cmd: "/bin/true", Cwd: t.TempDir()}).Encode()
		s.handleBgExec(context.Background(), proto.Frame{
			Type:    proto.FrameTypeBgExecRequest,
			ReqID:   "bg-" + action,
			Payload: payload,
		})
		if lastResp.Err != "tool_forbidden" {
			t.Fatalf("action=%s: expected tool_forbidden when ExecEnabled=false, got %+v", action, lastResp)
		}
	}
}

func TestBgRegistrySurvivesReconnectAndKillsAllOnShutdown(t *testing.T) {
	srvTLS, cliTLS := testcerts.MustGenerate(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	listen, err := wss.Listen(ctx, "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()

	u := (&url.URL{Scheme: "wss", Host: listen.Addr().String(), Path: "/"}).String()
	bgReg := tools.NewBgRegistry()

	runCtx, stopDaemon := context.WithCancel(ctx)
	runDone := make(chan error, 1)
	go func() {
		runDone <- Run(runCtx, &config.DaemonConfig{
			GatewayURL:        u,
			DaemonName:        "lab-bg",
			RegistrationToken: "tok",
			E2EMode:           "disabled",
			ExecEnabled:       true,
			EnvAllowlist:      []string{"PATH", "SystemRoot"},
		}, Options{
			TLSConfig:    cliTLS,
			BgRegistry:   bgReg,
			BgGCInterval: 20 * time.Millisecond,
			BgGCTTL:      40 * time.Millisecond,
			Stderr:       io.Discard,
			DialerOptions: dialer.Options{
				Base: 10 * time.Millisecond,
				Cap:  30 * time.Millisecond,
			},
		})
	}()

	acceptDaemon := func() *wss.Conn {
		t.Helper()
		relay, err := listen.Accept(ctx)
		if err != nil {
			t.Fatalf("Accept: %v", err)
		}
		helloFrame, err := relay.Recv(ctx)
		if err != nil || helloFrame.Type != proto.FrameTypeHello {
			t.Fatalf("expected Hello, got %+v, %v", helloFrame, err)
		}
		if err := relay.Send(ctx, proto.Frame{Type: proto.FrameTypeHelloAck, Payload: []byte("session-lifecycle-v1")}); err != nil {
			t.Fatalf("send HelloAck: %v", err)
		}
		return relay
	}

	callBg := func(relay *wss.Conn, leaseID string, req bgproto.BgExecRequest) bgproto.BgExecResponse {
		t.Helper()
		p, _ := req.Encode()
		inner, _ := (proto.Frame{Type: proto.FrameTypeBgExecRequest, ReqID: "req-" + req.Action, Payload: p}).Encode()
		if err := relay.Send(ctx, proto.Frame{Type: proto.FrameTypeRoute, Payload: inner}); err != nil {
			t.Fatalf("send bg req: %v", err)
		}
		wrap, err := relay.Recv(ctx)
		if err != nil {
			t.Fatalf("recv bg resp: %v", err)
		}
		respInner, err := proto.Decode(wrap.Payload)
		if err != nil || respInner.Type != proto.FrameTypeBgExecResponse {
			t.Fatalf("unexpected inner %+v err=%v", respInner, err)
		}
		resp, err := bgproto.DecodeBgExecResponse(respInner.Payload)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Connection 1: spawn a long-running background process and a quick process for GC check.
	relay1 := acceptDaemon()
	if err := relay1.Send(ctx, proto.Frame{Type: proto.FrameTypeSessionStart, ReqID: "l1"}); err != nil {
		t.Fatal(err)
	}

	sleepCmd, sleepArgs := "/bin/sh", []string{"-c", "sleep 30"}
	shortCmd, shortArgs := "/bin/sh", []string{"-c", "exit 0"}
	if runtime.GOOS == "windows" {
		sleepCmd, sleepArgs = "cmd.exe", []string{"/c", "ping -n 30 127.0.0.1 >NUL"}
		shortCmd, shortArgs = "cmd.exe", []string{"/c", "exit 0"}
	}

	startedLong := callBg(relay1, "l1", bgproto.BgExecRequest{
		Action: "start",
		Cmd:    sleepCmd,
		Args:   sleepArgs,
		Cwd:    t.TempDir(),
		Label:  "long-sleeper",
	})
	if startedLong.Err != "" || startedLong.ProcessID == "" {
		t.Fatalf("start long bg failed: %+v", startedLong)
	}

	startedShort := callBg(relay1, "l1", bgproto.BgExecRequest{
		Action: "start",
		Cmd:    shortCmd,
		Args:   shortArgs,
		Cwd:    t.TempDir(),
		Label:  "short-job",
	})
	if startedShort.Err != "" {
		t.Fatalf("start short bg failed: %+v", startedShort)
	}

	// Simulate abrupt WebSocket disconnect!
	_ = relay1.Close()

	// Connection 2: daemon reconnects; long-sleeper MUST still be running in shared BgRegistry!
	relay2 := acceptDaemon()
	defer relay2.Close()
	if err := relay2.Send(ctx, proto.Frame{Type: proto.FrameTypeSessionStart, ReqID: "l2"}); err != nil {
		t.Fatal(err)
	}

	st := callBg(relay2, "l2", bgproto.BgExecRequest{Action: "status", ProcessID: startedLong.ProcessID})
	if st.Err != "" || st.State != "running" {
		t.Fatalf("expected long-sleeper still running across reconnect, got %+v", st)
	}

	// Wait briefly for GCLoop (interval=20ms, ttl=40ms) to collect the finished short-job.
	deadline := time.Now().Add(2 * time.Second)
	shortGCed := false
	for time.Now().Before(deadline) {
		chk := bgReg.Status(bgproto.BgExecRequest{Action: "status", ProcessID: startedShort.ProcessID})
		if chk.Err == "not_found" {
			shortGCed = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !shortGCed {
		t.Fatal("expected GCLoop to evict finished short-job")
	}

	// Shut down daemon runner: defer bgReg.KillAll() must kill long-sleeper!
	stopDaemon()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("Run returned error: %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("Run did not exit on context cancel")
	}

	after := bgReg.Status(bgproto.BgExecRequest{Action: "status", ProcessID: startedLong.ProcessID})
	if after.State == "running" {
		t.Fatalf("expected KillAll on daemon shutdown to terminate process, got %+v", after)
	}
}

func TestStreamRejectsDuplicateStreamIDWithoutDisruptingActiveStream(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	send, recv := startDaemonTestSessionWithOpts(t, &config.DaemonConfig{}, SessionOptions{
		Lifecycle: true,
		Stderr:    io.Discard,
	})
	send(proto.Frame{Type: proto.FrameTypeSessionStart, ReqID: "lease-dup"})

	open1, _ := (streamproto.StreamOpen{StreamID: "s-dup", RemoteHost: "127.0.0.1", RemotePort: port}).Encode()
	openFrame1, _ := (proto.Frame{Type: proto.FrameTypeStreamOpen, ReqID: "s-dup", Payload: open1}).Encode()
	send(proto.Frame{Type: proto.FrameTypeRoute, Payload: openFrame1})

	firstWrap := recv()
	firstInner, _ := proto.Decode(firstWrap.Payload)
	ack1, _ := streamproto.DecodeStreamAck(firstInner.Payload)
	if !ack1.Ok {
		t.Fatalf("first StreamOpen failed: %+v", ack1)
	}

	// Send duplicate StreamOpen with the SAME StreamID "s-dup".
	openFrame2, _ := (proto.Frame{Type: proto.FrameTypeStreamOpen, ReqID: "dup-req", Payload: open1}).Encode()
	send(proto.Frame{Type: proto.FrameTypeRoute, Payload: openFrame2})

	dupWrap := recv()
	dupInner, _ := proto.Decode(dupWrap.Payload)
	ack2, _ := streamproto.DecodeStreamAck(dupInner.Payload)
	if ack2.Ok || ack2.Err != "duplicate_stream" {
		t.Fatalf("expected duplicate_stream rejection, got %+v", ack2)
	}

	// Verify the original stream "s-dup" is still alive and echoes data!
	sd, _ := (streamproto.StreamData{StreamID: "s-dup", Data: []byte("still-alive")}).Encode()
	sdFrame, _ := (proto.Frame{Type: proto.FrameTypeStreamData, ReqID: "s-dup", Payload: sd}).Encode()
	send(proto.Frame{Type: proto.FrameTypeRoute, Payload: sdFrame})

	echoWrap := recv()
	echoInner, _ := proto.Decode(echoWrap.Payload)
	echoData, _ := streamproto.DecodeStreamData(echoInner.Payload)
	if string(echoData.Data) != "still-alive" {
		t.Fatalf("active stream broken by duplicate open: got %q", echoData.Data)
	}
}

func TestStreamSenderErrorShutsDownForwardCleanly(t *testing.T) {
	connClosed := make(chan struct{})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte("server-banner"))
		_, _ = io.Copy(io.Discard, c)
		close(connClosed)
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	var failData atomic.Bool
	failData.Store(true)
	s := newStateWithOptions(context.Background(), &config.DaemonConfig{}, nil, SessionOptions{
		SendOverride: func(_ context.Context, inner proto.Frame) error {
			if inner.Type == proto.FrameTypeStreamData && failData.Load() {
				return errors.New("simulated transport failure")
			}
			return nil
		},
	})

	openPayload, _ := (streamproto.StreamOpen{StreamID: "s-send-err", RemoteHost: "127.0.0.1", RemotePort: port}).Encode()
	s.dispatch(context.Background(), proto.Frame{Type: proto.FrameTypeStreamOpen, ReqID: "s-send-err", Payload: openPayload})

	select {
	case <-connClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("target TCP connection was not closed when sender returned an error")
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		_, exists := s.streams["s-send-err"]
		s.mu.Unlock()
		if !exists {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("stream slot was not removed after sender error")
}

func TestStreamClosedOnSessionEndAndOnDisconnect(t *testing.T) {
	closedCount := make(chan struct{}, 4)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
				closedCount <- struct{}{}
			}(c)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srvTLS, cliTLS := testcerts.MustGenerate(t)
	listen, err := wss.Listen(ctx, "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	u := (&url.URL{Scheme: "wss", Host: listen.Addr().String(), Path: "/"}).String()
	daemonConn, err := wss.Dial(ctx, u, transport.Credentials{}, cliTLS)
	if err != nil {
		t.Fatal(err)
	}
	relay, err := listen.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sessionDone := make(chan struct{})
	go func() {
		RunSession(ctx, daemonConn, &config.DaemonConfig{}, nil, true)
		close(sessionDone)
	}()

	openStream := func(streamID string) {
		t.Helper()
		p, _ := (streamproto.StreamOpen{StreamID: streamID, RemoteHost: "127.0.0.1", RemotePort: port}).Encode()
		inner, _ := (proto.Frame{Type: proto.FrameTypeStreamOpen, ReqID: streamID, Payload: p}).Encode()
		if err := relay.Send(ctx, proto.Frame{Type: proto.FrameTypeRoute, Payload: inner}); err != nil {
			t.Fatal(err)
		}
		wrap, err := relay.Recv(ctx)
		if err != nil {
			t.Fatal(err)
		}
		ackInner, _ := proto.Decode(wrap.Payload)
		ack, _ := streamproto.DecodeStreamAck(ackInner.Payload)
		if !ack.Ok {
			t.Fatalf("StreamOpen(%s) failed: %+v", streamID, ack)
		}
	}

	// 1. Active stream is closed on SessionEnd.
	_ = relay.Send(ctx, proto.Frame{Type: proto.FrameTypeSessionStart, ReqID: "l1"})
	openStream("s-lease-1")
	_ = relay.Send(ctx, proto.Frame{Type: proto.FrameTypeSessionEnd, ReqID: "l1"})
	select {
	case <-closedCount:
	case <-time.After(2 * time.Second):
		t.Fatal("active port_forward stream was not closed on SessionEnd")
	}
	if ack, err := relay.Recv(ctx); err != nil || ack.Type != proto.FrameTypeSessionEndAck {
		t.Fatalf("expected SessionEndAck, got %+v, %v", ack, err)
	}

	// 2. Active stream is closed on daemon WSS disconnect.
	_ = relay.Send(ctx, proto.Frame{Type: proto.FrameTypeSessionStart, ReqID: "l2"})
	openStream("s-lease-2")
	_ = relay.Close()
	select {
	case <-closedCount:
	case <-time.After(2 * time.Second):
		t.Fatal("active port_forward stream was not closed on WSS disconnect")
	}
	<-sessionDone
}

func TestStreamEnforcesForbiddenPortsAndLoopbackPolicy(t *testing.T) {
	send, recv := startDaemonTestSessionWithOpts(t, &config.DaemonConfig{
		ForbiddenPorts: []int{22},
	}, SessionOptions{
		Lifecycle: true,
		Stderr:    io.Discard,
	})
	send(proto.Frame{Type: proto.FrameTypeSessionStart, ReqID: "l-pol"})

	// Forbidden port 22 rejected.
	p1, _ := (streamproto.StreamOpen{StreamID: "s-ssh", RemoteHost: "127.0.0.1", RemotePort: 22}).Encode()
	f1, _ := (proto.Frame{Type: proto.FrameTypeStreamOpen, ReqID: "s-ssh", Payload: p1}).Encode()
	send(proto.Frame{Type: proto.FrameTypeRoute, Payload: f1})
	w1 := recv()
	in1, _ := proto.Decode(w1.Payload)
	ack1, _ := streamproto.DecodeStreamAck(in1.Payload)
	if ack1.Ok || ack1.Err != "port_forbidden" {
		t.Fatalf("expected port_forbidden, got %+v", ack1)
	}

	// Link-local metadata SSRF host rejected.
	p2, _ := (streamproto.StreamOpen{StreamID: "s-ssrf", RemoteHost: "169.254.169.254", RemotePort: 80}).Encode()
	f2, _ := (proto.Frame{Type: proto.FrameTypeStreamOpen, ReqID: "s-ssrf", Payload: p2}).Encode()
	send(proto.Frame{Type: proto.FrameTypeRoute, Payload: f2})
	w2 := recv()
	in2, _ := proto.Decode(w2.Payload)
	ack2, _ := streamproto.DecodeStreamAck(in2.Payload)
	if ack2.Ok || ack2.Err != "host_forbidden" {
		t.Fatalf("expected host_forbidden, got %+v", ack2)
	}
}

func TestDaemonLeaseEndRemovesPartialUpload(t *testing.T) {
	send, recv := startDaemonTestSessionWithOpts(t, &config.DaemonConfig{}, SessionOptions{Lifecycle: true, Stderr: io.Discard})
	send(proto.Frame{Type: proto.FrameTypeSessionStart, ReqID: "first"})
	dir := t.TempDir()
	startPartialUpload(t, dir, func(payload []byte) {
		send(proto.Frame{Type: proto.FrameTypeRoute, Payload: payload})
	})
	send(proto.Frame{Type: proto.FrameTypeSessionEnd, ReqID: "first"})
	if ack := recv(); ack.Type != proto.FrameTypeSessionEndAck || ack.ReqID != "first" {
		t.Fatalf("session end acknowledgement: %+v", ack)
	}
	assertNoPartialUpload(t, dir)
	send(proto.Frame{Type: proto.FrameTypeSessionStart, ReqID: "second"})
	ping, _ := (proto.Frame{Type: proto.FrameTypePing, ReqID: "upload"}).Encode()
	send(proto.Frame{Type: proto.FrameTypeRoute, Payload: ping})
	frame := recv()
	pong, err := proto.Decode(frame.Payload)
	if err != nil || frame.Type != proto.FrameTypeRoute || pong.Type != proto.FrameTypePong || pong.ReqID != "upload" {
		t.Fatalf("new lease did not respond to ping: %+v, %v", frame, err)
	}
}

func startPartialUpload(t *testing.T, dir string, send func([]byte)) {
	t.Helper()
	payload, _ := (fileproto.UploadRequest{Source: "chunks", DestPath: filepath.Join(dir, "destination")}).Encode()
	request, _ := (proto.Frame{Type: proto.FrameTypeUploadRequest, ReqID: "upload", Payload: payload}).Encode()
	send(request)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(files) == 1 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("daemon did not open partial upload")
}

func assertNoPartialUpload(t *testing.T, dir string) {
	t.Helper()
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 0 {
		t.Fatalf("session retained upload files: %v, %v", files, err)
	}
}

func TestDaemonLegacyNoiseNegotiationCancelsPreviousLease(t *testing.T) {
	daemonKey, err := e2e.GenerateStatic()
	if err != nil {
		t.Fatal(err)
	}
	bridgeKey, err := e2e.GenerateStatic()
	if err != nil {
		t.Fatal(err)
	}
	deps := &E2EDeps{NoiseKey: daemonKey, Prologue: []byte("test"), Mode: "required", AllowedPubs: [][]byte{bridgeKey.Pub()}}
	send, recv := startDaemonTestSessionWithOpts(t, &config.DaemonConfig{}, SessionOptions{E2E: deps, Lifecycle: false, Stderr: io.Discard})
	firstID := [8]byte{1}
	first := daemonNoiseTestHandshake(t, deps, bridgeKey, firstID, send, recv)
	dir := t.TempDir()
	startPartialUpload(t, dir, func(payload []byte) {
		sealed, err := first.Encrypt(firstID[:], payload)
		if err != nil {
			t.Fatal(err)
		}
		send(proto.Frame{Type: proto.FrameTypeRoute, Payload: append(firstID[:], sealed...)})
	})
	daemonNoiseTestHandshake(t, deps, bridgeKey, [8]byte{2}, send, recv)
	assertNoPartialUpload(t, dir)
}

func daemonNoiseTestHandshake(t *testing.T, deps *E2EDeps, bridgeKey *e2e.StaticKey, id [8]byte, send func(proto.Frame), recv func() proto.Frame) *e2e.Session {
	t.Helper()
	initiator, err := e2e.NewInitiator(bridgeKey, deps.NoiseKey.Pub(), deps.Prologue)
	if err != nil {
		t.Fatal(err)
	}
	message, err := initiator.WriteMessage1()
	if err != nil {
		t.Fatal(err)
	}
	reqID := hex.EncodeToString(id[:])
	send(proto.Frame{Type: proto.FrameTypeNoiseInit, ReqID: reqID, Payload: message})
	response := recv()
	if response.Type != proto.FrameTypeNoiseResp || response.ReqID != reqID {
		t.Fatalf("unexpected Noise response: %+v", response)
	}
	session, err := initiator.ReadMessage2(response.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return session
}
