package tools

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/proto"
	"github.com/pw0rld/agbridge/internal/streamproto"
)

func startEchoServer(t *testing.T) *net.TCPAddr {
	t.Helper()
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
				_, _ = io.Copy(c, c)
				_ = c.Close()
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr)
}

type captureSender struct {
	mu     sync.Mutex
	frames []proto.Frame
}

func (s *captureSender) send(f proto.Frame) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.frames = append(s.frames, f)
	return nil
}

func (s *captureSender) snapshot() []proto.Frame {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]proto.Frame, len(s.frames))
	copy(out, s.frames)
	return out
}

func (s *captureSender) firstOfType(t proto.FrameType) (proto.Frame, bool) {
	for _, f := range s.snapshot() {
		if f.Type == t {
			return f, true
		}
	}
	return proto.Frame{}, false
}

func waitFor(t *testing.T, cond func() bool, timeout time.Duration, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for: %s", msg)
}

func TestPortForwardHappy(t *testing.T) {
	addr := startEchoServer(t)
	cap := &captureSender{}
	inbound := make(chan streamproto.StreamData, 16)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- HandleStreamOpen(ctx,
			streamproto.StreamOpen{StreamID: "s1", RemoteHost: "127.0.0.1", RemotePort: addr.Port},
			nil, inbound, cap.send)
	}()

	waitFor(t, func() bool {
		f, ok := cap.firstOfType(proto.FrameTypeStreamAck)
		if !ok {
			return false
		}
		ack, _ := streamproto.DecodeStreamAck(f.Payload)
		return ack.Ok
	}, 2*time.Second, "StreamAck ok=true")

	inbound <- streamproto.StreamData{StreamID: "s1", Data: []byte("hello")}

	waitFor(t, func() bool {
		for _, f := range cap.snapshot() {
			if f.Type == proto.FrameTypeStreamData {
				sd, _ := streamproto.DecodeStreamData(f.Payload)
				if string(sd.Data) == "hello" {
					return true
				}
			}
		}
		return false
	}, 2*time.Second, "echoed StreamData")

	close(inbound)
	if err := <-done; err != nil {
		t.Fatalf("HandleStreamOpen returned unexpected err: %v", err)
	}

	frames := cap.snapshot()
	if len(frames) == 0 || frames[len(frames)-1].Type != proto.FrameTypeStreamClose {
		t.Fatalf("expected StreamClose to be final frame after WaitGroup drain, got %+v", frames)
	}
	sc, _ := streamproto.DecodeStreamClose(frames[len(frames)-1].Payload)
	if sc.StreamID != "s1" {
		t.Errorf("close stream_id: %q", sc.StreamID)
	}
}

func TestPortForwardEmptyHostDefaultsLoopback(t *testing.T) {
	addr := startEchoServer(t)
	cap := &captureSender{}
	inbound := make(chan streamproto.StreamData)
	close(inbound)

	err := HandleStreamOpen(context.Background(),
		streamproto.StreamOpen{StreamID: "s-empty", RemoteHost: "", RemotePort: addr.Port},
		nil, inbound, cap.send)
	if err != nil {
		t.Fatalf("HandleStreamOpen: %v", err)
	}
	f, ok := cap.firstOfType(proto.FrameTypeStreamAck)
	if !ok {
		t.Fatal("missing StreamAck")
	}
	ack, _ := streamproto.DecodeStreamAck(f.Payload)
	if !ack.Ok {
		t.Errorf("expected empty RemoteHost to connect to 127.0.0.1, got err=%q", ack.Err)
	}
}

func TestPortForwardForbiddenPort(t *testing.T) {
	cap := &captureSender{}
	inbound := make(chan streamproto.StreamData)
	err := HandleStreamOpen(context.Background(),
		streamproto.StreamOpen{StreamID: "s1", RemoteHost: "127.0.0.1", RemotePort: 22},
		[]int{22, 2375}, inbound, cap.send)
	if err != nil {
		t.Fatalf("HandleStreamOpen: %v", err)
	}
	f, ok := cap.firstOfType(proto.FrameTypeStreamAck)
	if !ok {
		t.Fatal("expected StreamAck")
	}
	ack, _ := streamproto.DecodeStreamAck(f.Payload)
	if ack.Ok {
		t.Error("expected ok=false")
	}
	if ack.Err != "port_forbidden" {
		t.Errorf("err: %q", ack.Err)
	}
}

func TestPortForwardInvalidPortRange(t *testing.T) {
	for _, badPort := range []int{-1, 0, 65536, 100000} {
		cap := &captureSender{}
		inbound := make(chan streamproto.StreamData)
		err := HandleStreamOpen(context.Background(),
			streamproto.StreamOpen{StreamID: "s-port", RemoteHost: "127.0.0.1", RemotePort: badPort},
			nil, inbound, cap.send)
		if err != nil {
			t.Fatalf("port=%d HandleStreamOpen err: %v", badPort, err)
		}
		f, ok := cap.firstOfType(proto.FrameTypeStreamAck)
		if !ok {
			t.Fatalf("port=%d expected StreamAck", badPort)
		}
		ack, _ := streamproto.DecodeStreamAck(f.Payload)
		if ack.Ok || ack.Err != "invalid_port" {
			t.Errorf("port=%d got ack=%+v, want Ok=false Err=invalid_port", badPort, ack)
		}
	}
}

func TestPortForwardBlocksNonLoopbackAndMetadataHosts(t *testing.T) {
	blockedHosts := []string{
		"169.254.169.254",
		"fe80::1",
		"0.0.0.0",
		"::",
		"224.0.0.1",
		"255.255.255.255",
		"10.0.0.1",
		"192.168.1.1",
		"example.com",
	}
	for _, h := range blockedHosts {
		cap := &captureSender{}
		inbound := make(chan streamproto.StreamData)
		err := HandleStreamOpen(context.Background(),
			streamproto.StreamOpen{StreamID: "s-host", RemoteHost: h, RemotePort: 80},
			nil, inbound, cap.send)
		if err != nil {
			t.Fatalf("host=%s HandleStreamOpen err: %v", h, err)
		}
		f, ok := cap.firstOfType(proto.FrameTypeStreamAck)
		if !ok {
			t.Fatalf("host=%s expected StreamAck", h)
		}
		ack, _ := streamproto.DecodeStreamAck(f.Payload)
		if ack.Ok || ack.Err != "host_forbidden" {
			t.Errorf("host=%s got ack=%+v, want Ok=false Err=host_forbidden", h, ack)
		}
	}
}

func TestPortForwardPropagatesSenderError(t *testing.T) {
	addr := startEchoServer(t)
	inbound := make(chan streamproto.StreamData, 4)
	wantErr := errors.New("wss write broken")

	var mu sync.Mutex
	var seenAck bool
	failingSender := func(f proto.Frame) error {
		mu.Lock()
		defer mu.Unlock()
		if f.Type == proto.FrameTypeStreamAck {
			seenAck = true
			return nil
		}
		if f.Type == proto.FrameTypeStreamData {
			return wantErr
		}
		return nil
	}

	inbound <- streamproto.StreamData{StreamID: "s-err", Data: []byte("trigger")}
	err := HandleStreamOpen(context.Background(),
		streamproto.StreamOpen{StreamID: "s-err", RemoteHost: "127.0.0.1", RemotePort: addr.Port},
		nil, inbound, failingSender)
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected sender error %v to propagate, got %v (seenAck=%v)", wantErr, err, seenAck)
	}
}

func TestPortForwardDialFailure(t *testing.T) {
	cap := &captureSender{}
	inbound := make(chan streamproto.StreamData)
	err := HandleStreamOpen(context.Background(),
		streamproto.StreamOpen{StreamID: "s1", RemoteHost: "127.0.0.1", RemotePort: 1},
		nil, inbound, cap.send)
	if err != nil {
		t.Fatalf("HandleStreamOpen: %v", err)
	}
	f, ok := cap.firstOfType(proto.FrameTypeStreamAck)
	if !ok {
		t.Fatal("expected StreamAck")
	}
	ack, _ := streamproto.DecodeStreamAck(f.Payload)
	if ack.Ok {
		t.Error("expected ok=false on dial failure")
	}
	if ack.Err == "" {
		t.Error("expected non-empty err")
	}
}
