package gateway

import (
	"context"
	"errors"
	"strconv"
	"sync"

	"github.com/pw0rld/agbridge/internal/proto"
)

// DaemonProxy holds the live daemon connection and its single bridge lease.
type DaemonProxy struct {
	conn      connIO
	lifecycle bool
	mu        sync.Mutex
	done      chan struct{}
	nextLease uint64
	lease     *bridgeLease
}

// bridgeLease is reserved until the daemon acknowledges cancellation or its
// connection closes. The same lease owns both the request and reply paths.
type bridgeLease struct {
	id     string
	conn   connIO
	ctx    context.Context
	endAck chan struct{}
	ending bool // protected by the daemon proxy mutex
}

var (
	errDaemonBusy    = errors.New("daemon_busy")
	errDaemonOffline = errors.New("daemon_offline")
)

func NewDaemonProxy(c connIO, lifecycle bool) *DaemonProxy {
	return &DaemonProxy{conn: c, lifecycle: lifecycle, done: make(chan struct{})}
}

func (p *DaemonProxy) acquire(ctx context.Context, c connIO) (*bridgeLease, error) {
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
	p.nextLease++
	p.lease = &bridgeLease{
		id: strconv.FormatUint(p.nextLease, 10), conn: c, ctx: ctx,
		endAck: make(chan struct{}, 1),
	}
	return p.lease, nil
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
	p.mu.Unlock()
	_ = p.conn.Close()
}

func (p *DaemonProxy) end(ctx context.Context, lease *bridgeLease) {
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
	if lease == nil || lease.ending {
		p.mu.Unlock()
		return
	}
	p.mu.Unlock()
	if err := lease.conn.Send(lease.ctx, f); err != nil {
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

// Unregister removes name. No-op if absent.
func (r *Registry) Unregister(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.daemons, name)
}

// Lookup returns the proxy for name, ok=false if absent.
func (r *Registry) Lookup(name string) (*DaemonProxy, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.daemons[name]
	return p, ok
}
