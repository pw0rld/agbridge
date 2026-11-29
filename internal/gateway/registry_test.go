package gateway

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/proto"
)

// stubConn implements connIO + Close for registry testing.
type stubConn struct {
	closed bool
}

func (s *stubConn) Send(context.Context, proto.Frame) error   { return nil }
func (s *stubConn) Recv(context.Context) (proto.Frame, error) { return proto.Frame{}, nil }
func (s *stubConn) Close() error                              { s.closed = true; return nil }

func TestRegistryRegisterLookupUnregister(t *testing.T) {
	r := NewRegistry()
	c := &stubConn{}
	p := NewDaemonProxy(c, false)
	if err := r.Register("lab01", p); err != nil {
		t.Fatalf("register: %v", err)
	}
	got, ok := r.Lookup("lab01")
	if !ok || got != p {
		t.Errorf("lookup: got %v ok=%v", got, ok)
	}
	r.Unregister("lab01")
	if _, ok := r.Lookup("lab01"); ok {
		t.Errorf("still present after unregister")
	}
}

func TestRegistryRejectsDuplicate(t *testing.T) {
	r := NewRegistry()
	_ = r.Register("lab01", NewDaemonProxy(&stubConn{}, false))
	if err := r.Register("lab01", NewDaemonProxy(&stubConn{}, false)); err == nil {
		t.Errorf("expected duplicate-registration error")
	}
}

func TestClosedDaemonCannotAcquireLease(t *testing.T) {
	daemon := &stubConn{}
	p := NewDaemonProxy(daemon, false)
	if _, err := p.acquire(context.Background(), &stubConn{}); err != nil {
		t.Fatal(err)
	}
	p.Close()
	if !daemon.closed {
		t.Fatal("proxy did not close its daemon connection")
	}
	if _, err := p.acquire(context.Background(), &stubConn{}); err != errDaemonOffline {
		t.Fatalf("acquire after close: %v", err)
	}
}

func TestUnacknowledgedLeaseClosesDaemon(t *testing.T) {
	daemon := &stubConn{}
	p := NewDaemonProxy(daemon, true)
	lease, err := p.acquire(context.Background(), &stubConn{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	p.end(ctx, lease)
	if !daemon.closed {
		t.Fatal("proxy did not close daemon without a session end acknowledgement")
	}
	if _, err := p.acquire(context.Background(), &stubConn{}); err != errDaemonOffline {
		t.Fatalf("new lease after acknowledgement timeout: %v", err)
	}
}

type blockingBridgeConn struct {
	unblock chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func (b *blockingBridgeConn) Recv(ctx context.Context) (proto.Frame, error) {
	<-ctx.Done()
	return proto.Frame{}, ctx.Err()
}

func (b *blockingBridgeConn) Send(ctx context.Context, _ proto.Frame) error {
	select {
	case <-b.unblock:
		return nil
	case <-b.closed:
		return context.Canceled
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (b *blockingBridgeConn) Close() error {
	b.once.Do(func() { close(b.closed) })
	return nil
}

func TestRegistryReplaceAndUnregisterProxy(t *testing.T) {
	r := NewRegistry()
	p1 := NewDaemonProxy(&stubConn{}, true)
	p2 := NewDaemonProxy(&stubConn{}, true)
	if err := r.Register("lab01", p1); err != nil {
		t.Fatal(err)
	}
	displaced := r.Replace("lab01", p2)
	if displaced != p1 {
		t.Fatalf("Replace returned %v, want p1", displaced)
	}
	// Deferred UnregisterProxy from p1 must NOT remove p2!
	r.UnregisterProxy("lab01", p1)
	if got, ok := r.Lookup("lab01"); !ok || got != p2 {
		t.Fatalf("Lookup after stale UnregisterProxy = (%v, %v), want p2", got, ok)
	}
	r.UnregisterProxy("lab01", p2)
	if _, ok := r.Lookup("lab01"); ok {
		t.Fatal("expected lab01 removed after matching UnregisterProxy")
	}
}

func TestSlowBridgeOutboxOverflowClosesBridgeWithoutBlockingDeliver(t *testing.T) {
	daemon := &stubConn{}
	p := NewDaemonProxy(daemon, true)
	p.outboxCap = 4

	slowBridge := &blockingBridgeConn{
		unblock: make(chan struct{}),
		closed:  make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	lease, err := p.acquireWithCancel(ctx, cancel, slowBridge)
	if err != nil {
		t.Fatal(err)
	}

	// Send more frames than outboxCap while slowBridge.Send is blocked.
	// deliver MUST return promptly and abort slowBridge without stalling.
	done := make(chan struct{})
	go func() {
		for i := 0; i < 16; i++ {
			p.deliver(proto.Frame{Type: proto.FrameTypeRoute, Payload: []byte("chunk")})
		}
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("p.deliver blocked on stalled bridge")
	}

	select {
	case <-slowBridge.closed:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("stalled bridge connection was not closed on outbox overflow")
	}

	// Subsequent SessionEndAck must still be processed without hanging.
	endDone := make(chan struct{})
	go func() {
		endCtx, endCancel := context.WithTimeout(context.Background(), time.Second)
		defer endCancel()
		p.end(endCtx, lease)
		close(endDone)
	}()
	time.Sleep(10 * time.Millisecond)
	p.deliver(proto.Frame{Type: proto.FrameTypeSessionEndAck, ReqID: lease.id})
	select {
	case <-endDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("p.end hung after slow bridge abort")
	}
}
