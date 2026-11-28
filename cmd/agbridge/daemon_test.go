//go:build !windows

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/e2e"
	"github.com/pw0rld/agbridge/internal/fileproto"
	"github.com/pw0rld/agbridge/internal/proto"
	"github.com/pw0rld/agbridge/internal/transport"
	"github.com/pw0rld/agbridge/internal/transport/testcerts"
	"github.com/pw0rld/agbridge/internal/transport/wss"
)

func TestEffectiveDefaultWorkingDir(t *testing.T) {
	// configured value wins
	if got := effectiveDefaultWorkingDir(&config.DaemonConfig{DefaultWorkingDir: "/srv/work"}); got != "/srv/work" {
		t.Fatalf("configured: got %q, want /srv/work", got)
	}
	// empty → daemon user home
	home, _ := os.UserHomeDir()
	if got := effectiveDefaultWorkingDir(&config.DaemonConfig{}); got != home {
		t.Fatalf("fallback: got %q, want %q", got, home)
	}
}

func TestFileChunkDeliveryStopsWhenConsumerExits(t *testing.T) {
	s := &daemonState{writes: make(map[string]*writeSlot)}
	slot := s.beginWrite("write")
	if s.beginWrite("write") != nil {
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
	if s.beginWrite("write") == nil {
		t.Fatal("completed request still owns the slot")
	}
}

func TestFileChunkWaitHonorsIdleTimeout(t *testing.T) {
	slot := &writeSlot{inbound: make(chan fileproto.FileChunk)}
	if _, err := slot.nextChunk(context.Background(), time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want idle timeout", err)
	}
}

func startDaemonTestSession(t *testing.T, deps *daemonE2EDeps, lifecycle bool) (func(proto.Frame), func() proto.Frame) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	srvTLS, cliTLS := testcerts.MustGenerate(t)
	listen, err := wss.Listen(ctx, "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listen.Close() })
	u := (&url.URL{Scheme: "wss", Host: listen.Addr().String(), Path: "/"}).String()
	daemon, err := wss.Dial(ctx, u, transport.Credentials{}, cliTLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { daemon.Close() })
	relay, err := listen.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { relay.Close() })
	go runDaemonSession(ctx, daemon, &config.DaemonConfig{}, deps, lifecycle)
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

func TestDaemonLeaseEndRemovesPartialUpload(t *testing.T) {
	send, recv := startDaemonTestSession(t, nil, true)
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
	deps := &daemonE2EDeps{noiseKey: daemonKey, prologue: []byte("test"), mode: "required", allowedPubs: [][]byte{bridgeKey.Pub()}}
	send, recv := startDaemonTestSession(t, deps, false)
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

func daemonNoiseTestHandshake(t *testing.T, deps *daemonE2EDeps, bridgeKey *e2e.StaticKey, id [8]byte, send func(proto.Frame), recv func() proto.Frame) *e2e.Session {
	t.Helper()
	initiator, err := e2e.NewInitiator(bridgeKey, deps.noiseKey.Pub(), deps.prologue)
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
