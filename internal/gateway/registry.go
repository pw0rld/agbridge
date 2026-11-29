package gateway

import (
	"context"
	"errors"
	"strconv"
	"sync"

	"github.com/pw0rld/agbridge/internal/proto"
)

const defaultLeaseOutboxCap = 256

type connPinger interface {
	Ping(context.Context) error
}

type connPongAger interface {
	LastPongAgeMs() int64
}

// DaemonProxy holds the live daemon connection and its single bridge lease.
type DaemonProxy struct {
	conn      connIO
	lifecycle bool
	outboxCap int
	ready     chan struct{}
	readyOnce sync.Once
	mu        sync.Mutex
	done      chan struct{}
	nextLease uint64
	lease     *bridgeLease
}

// bridgeLease is reserved until the daemon acknowledges cancellation or its
// connection closes. Outbound frames from daemon -> bridge flow through a
// bounded per-lease outbox drained by a dedicated goroutine so a stalled
// bridge never blocks handleDaemon's read loop.
type bridgeLease struct {
	id       string
	conn     connIO
	ctx      context.Context
	cancel   context.CancelFunc
	outbox   chan proto.Frame
	stop     chan struct{}
	stopOnce sync.Once
	endAck   chan struct{}
	ending   bool // protected by DaemonProxy.mu
	failed   bool // protected by DaemonProxy.mu
}

func (l *bridgeLease) stopWriter() {
	l.stopOnce.Do(func() {
		close(l.stop)
	})
}

var (
	errDaemonBusy    = errors.New("daemon_busy")
	errDaemonOffline = errors.New("daemon_offline")
)

// NewDaemonProxy returns a ready DaemonProxy wrapping c.
func NewDaemonProxy(c connIO, lifecycle bool) *DaemonProxy {
	return &DaemonProxy{
		conn:      c,
		lifecycle: lifecycle,
		outboxCap: defaultLeaseOutboxCap,
		done:      make(chan struct{}),
	}
}

// newPendingDaemonProxy returns a DaemonProxy whose acquire calls wait until
// markReady() is called (after HelloAck has been written to the daemon).
func newPendingDaemonProxy(c connIO, lifecycle bool) *DaemonProxy {
	p := NewDaemonProxy(c, lifecycle)
	p.ready = make(chan struct{})
	return p
}

func (p *DaemonProxy) markReady() {
	if p.ready != nil {
		p.readyOnce.Do(func() {
			close(p.ready)
		})
	}
}

// IsClosed reports whether the daemon proxy has been closed.
func (p *DaemonProxy) IsClosed() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// IsBusy reports whether an active or ending bridge lease currently occupies p.
func (p *DaemonProxy) IsBusy() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.IsClosed() {
		return false
	}
	return p.lease != nil
}

// LastPongAgeMs returns the daemon socket's last pong/activity age in ms, or -1.
func (p *DaemonProxy) LastPongAgeMs() int64 {
	if ager, ok := p.conn.(connPongAger); ok {
		return ager.LastPongAgeMs()
	}
	return -1
}

// probe checks whether the underlying daemon connection responds within ctx.
func (p *DaemonProxy) probe(ctx context.Context) bool {
	if p.IsClosed() {
		return false
	}
	if pinger, ok := p.conn.(connPinger); ok {
		return pinger.Ping(ctx) == nil
	}
	return !p.IsClosed()
}

func (p *DaemonProxy) acquire(ctx context.Context, c connIO) (*bridgeLease, error) {
	return p.acquireWithCancel(ctx, nil, c)
}

func (p *DaemonProxy) acquireWithCancel(ctx context.Context, cancel context.CancelFunc, c connIO) (*bridgeLease, error) {
	if p.ready != nil {
		select {
		case <-p.ready:
		case <-p.done:
			return nil, errDaemonOffline
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case <-p.done:
		return nil, errDaemonOffline
	default:
	}
	if p.lease != nil {
		return nil, errDaemonBusy
	}
	capSize := p.outboxCap
	if capSize <= 0 {
		capSize = defaultLeaseOutboxCap
	}
	p.nextLease++
	lease := &bridgeLease{
		id:     strconv.FormatUint(p.nextLease, 10),
		conn:   c,
		ctx:    ctx,
		cancel: cancel,
		outbox: make(chan proto.Frame, capSize),
		stop:   make(chan struct{}),
		endAck: make(chan struct{}, 1),
	}
	p.lease = lease
	go p.runLeaseWriter(lease)
	return lease, nil
}

func (p *DaemonProxy) runLeaseWriter(lease *bridgeLease) {
	for {
		// Prioritize queued frames before stopping on normal cancellation unless
		// the lease or proxy was explicitly stopped.
		select {
		case <-lease.stop:
			return
		case <-p.done:
			return
		default:
		}
		select {
		case f := <-lease.outbox:
			if err := lease.conn.Send(lease.ctx, f); err != nil {
				p.failLease(lease)
				return
			}
		case <-lease.stop:
			return
		case <-p.done:
			return
		case <-lease.ctx.Done():
			return
		}
	}
}

func (p *DaemonProxy) failLease(lease *bridgeLease) {
	p.mu.Lock()
	if lease.failed {
		p.mu.Unlock()
		return
	}
	lease.failed = true
	p.mu.Unlock()
	lease.stopWriter()
	if lease.cancel != nil {
		lease.cancel()
	}
	_ = lease.conn.Close()
}

func (p *DaemonProxy) Close() {
	p.mu.Lock()
	select {
	case <-p.done:
		p.mu.Unlock()
		return
	default:
		close(p.done)
	}
	lease := p.lease
	p.lease = nil
	p.mu.Unlock()
	if lease != nil {
		lease.stopWriter()
		if lease.cancel != nil {
			lease.cancel()
		}
	}
	_ = p.conn.Close()
}

func (p *DaemonProxy) end(ctx context.Context, lease *bridgeLease) {
	lease.stopWriter()
	if !p.lifecycle {
		// This daemon cannot cancel individual bridge operations. Reconnect to
		// discard its old tools and Noise state before admitting a new bridge.
		p.Close()
		return
	}
	p.mu.Lock()
	if p.lease != lease {
		p.mu.Unlock()
		return
	}
	lease.ending = true
	p.mu.Unlock()

	if err := p.conn.Send(ctx, proto.Frame{Type: proto.FrameTypeSessionEnd, ReqID: lease.id}); err != nil {
		p.Close()
		return
	}
	select {
	case <-lease.endAck:
		p.mu.Lock()
		if p.lease == lease {
			p.lease = nil
		}
		p.mu.Unlock()
	case <-p.done:
	case <-ctx.Done():
		p.Close()
	}
}

func (p *DaemonProxy) deliver(f proto.Frame) {
	p.mu.Lock()
	lease := p.lease
	if f.Type == proto.FrameTypeSessionEndAck {
		if lease != nil && lease.ending && lease.id == f.ReqID {
			select {
			case lease.endAck <- struct{}{}:
			default:
			}
		}
		p.mu.Unlock()
		return
	}
	if lease == nil || lease.ending || lease.failed {
		p.mu.Unlock()
		return
	}
	select {
	case lease.outbox <- f:
		p.mu.Unlock()
	default:
		lease.failed = true
		p.mu.Unlock()
		lease.stopWriter()
		if lease.cancel != nil {
			lease.cancel()
		}
		_ = lease.conn.Close()
	}
}

// Registry tracks online daemons by name. Concurrent-safe.
type Registry struct {
	mu      sync.RWMutex
	daemons map[string]*DaemonProxy
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{daemons: make(map[string]*DaemonProxy)}
}

var ErrRegistryDuplicate = errors.New("gateway: daemon already registered with that name")

// Register adds proxy under name. Returns ErrRegistryDuplicate if name is taken.
func (r *Registry) Register(name string, p *DaemonProxy) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.daemons[name]; exists {
		return ErrRegistryDuplicate
	}
	r.daemons[name] = p
	return nil
}

// Replace installs p under name unconditionally and returns any displaced proxy.
func (r *Registry) Replace(name string, p *DaemonProxy) *DaemonProxy {
	r.mu.Lock()
	defer r.mu.Unlock()
	old := r.daemons[name]
	r.daemons[name] = p
	return old
}

// CompareAndReplace installs newProxy under name only when the current entry
// is expectedOld (or absent). Prevents concurrent reconnects from clobbering
// a fresher proxy.
func (r *Registry) CompareAndReplace(name string, expectedOld, newProxy *DaemonProxy) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	cur, exists := r.daemons[name]
	if exists && cur != expectedOld {
		return false
	}
	r.daemons[name] = newProxy
	return true
}

// Unregister removes name unconditionally. Kept for compatibility.
func (r *Registry) Unregister(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.daemons, name)
}

// UnregisterProxy removes name only if the registered proxy is still p,
// preventing a superseded daemon's deferred cleanup from evicting its replacement.
func (r *Registry) UnregisterProxy(name string, p *DaemonProxy) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.daemons[name] == p {
		delete(r.daemons, name)
	}
}

// Lookup returns the proxy for name, ok=false if absent.
func (r *Registry) Lookup(name string) (*DaemonProxy, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.daemons[name]
	return p, ok
}
