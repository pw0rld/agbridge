package gateway

import (
	"context"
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
