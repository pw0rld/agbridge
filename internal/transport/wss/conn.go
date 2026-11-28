// Package wss implements transport.Transport on top of TLS 1.3 + WebSocket.
package wss

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pw0rld/agbridge/internal/proto"
	"github.com/pw0rld/agbridge/internal/transport"
)

// Ping idle connections every 5s. Active data writes have their own
// deadline, and data received while reading a frame counts as activity.
const (
	defaultPingInterval = 5 * time.Second
	defaultWriteTimeout = 30 * time.Second
	// Keep an idle relay leg alive while its peer finishes a bounded write.
	defaultPongTimeout = defaultWriteTimeout + 2*defaultPingInterval
	handshakeTimeout   = 10 * time.Second
)

// KeepaliveOpts configures WebSocket-layer ping/pong. Zero values yield the
// defaults; set Disable to skip the keepalive goroutine entirely (useful in
// tests where you don't want background ticks).
type KeepaliveOpts struct {
	PingInterval time.Duration
	PongTimeout  time.Duration
	Disable      bool
}

// Conn wraps a *websocket.Conn and speaks proto.Frame on top. Send is
// serialized internally; Recv is single-reader only.
type Conn struct {
	ws        *websocket.Conn
	identity  transport.Identity
	writeSlot chan struct{}
	lastPong  atomic.Int64 // unix nanos; 0 = none yet
	lastRecv  atomic.Int64 // latest inbound pong, ping, or binary payload activity from peer
	lastIO    atomic.Int64 // latest payload progress or received control frame
	pongMu    sync.Mutex
	pongCh    chan struct{}
	kaStop    chan struct{}
	closedCh  chan struct{}
	closeOnce sync.Once
	closeErr  error
}

// NewConn wraps an existing *websocket.Conn (typically after upgrade/dial)
// and starts WebSocket-layer keepalive with default cadence. Identity comes
// from the handshake.
func NewConn(ws *websocket.Conn, id transport.Identity) *Conn {
	return NewConnWithKeepalive(ws, id, KeepaliveOpts{})
}

// NewConnWithKeepalive is the same as NewConn but lets callers override the
// ping cadence — or disable it for unit tests.
func NewConnWithKeepalive(ws *websocket.Conn, id transport.Identity, opts KeepaliveOpts) *Conn {
	c := &Conn{
		ws:        ws,
		identity:  id,
		writeSlot: make(chan struct{}, 1),
		pongCh:    make(chan struct{}),
		closedCh:  make(chan struct{}),
	}
	ws.SetReadLimit(proto.MaxFrameBytes)
	ws.SetPongHandler(func(string) error {
		now := time.Now().UnixNano()
		c.lastPong.Store(now)
		c.lastRecv.Store(now)
		c.lastIO.Store(now)
		c.pongMu.Lock()
		close(c.pongCh)
		c.pongCh = make(chan struct{})
		c.pongMu.Unlock()
		return nil
	})
	replyToPing := ws.PingHandler()
	ws.SetPingHandler(func(data string) error {
		now := time.Now().UnixNano()
		c.lastRecv.Store(now)
		c.lastIO.Store(now)
		return replyToPing(data)
	})
	if opts.Disable {
		return c
	}
	pi := opts.PingInterval
	if pi <= 0 {
		pi = defaultPingInterval
	}
	pt := opts.PongTimeout
	if pt <= 0 {
		pt = defaultPongTimeout
	}
	c.kaStop = make(chan struct{})
	go c.keepaliveLoop(pi, pt)
	return c
}

func (c *Conn) keepaliveLoop(interval, timeout time.Duration) {
	start := time.Now()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-c.kaStop:
			return
		case <-t.C:
			if err := c.ping(start, interval, timeout); err != nil {
				_ = c.Close()
				return
			}
		}
	}
}

func (c *Conn) ping(start time.Time, interval, timeout time.Duration) error {
	// Gorilla control frames share the wire writer with data frames. A
	// slow data write has its own deadline; don't compete with it here.
	select {
	case c.writeSlot <- struct{}{}:
		defer func() { <-c.writeSlot }()
	default:
		return nil
	}
	last := start
	if v := c.lastIO.Load(); v != 0 {
		last = time.Unix(0, v)
	}
	idle := time.Since(last)
	if idle >= timeout {
		return context.DeadlineExceeded
	}
	if idle < interval {
		return nil
	}
	err := c.ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(min(interval, time.Second)))
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() && networkError.Temporary() {
		// Gorilla marks control-write lock timeouts as temporary. It treats
		// actual socket write failures as fatal, so retire the connection.
		return nil
	}
	return err
}

// Ping sends an immediate WebSocket Ping control frame and waits for a Pong
// (or fresh inbound activity on the socket) within ctx. Used by the gateway
// to distinguish a healthy live daemon from a blackholed/zombie socket.
func (c *Conn) Ping(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	select {
	case <-c.closedCh:
		return net.ErrClosed
	default:
	}

	c.pongMu.Lock()
	waitCh := c.pongCh
	c.pongMu.Unlock()
	beforeRecv := time.Now().UnixNano()

	select {
	case c.writeSlot <- struct{}{}:
	case <-c.closedCh:
		return net.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
	deadline := time.Now().Add(time.Second)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	err := c.ws.WriteControl(websocket.PingMessage, []byte("probe"), deadline)
	<-c.writeSlot
	if err != nil {
		return err
	}

	select {
	case <-waitCh:
		return nil
	case <-c.closedCh:
		return net.ErrClosed
	case <-ctx.Done():
		if c.lastRecv.Load() >= beforeRecv {
			return nil
		}
		return ctx.Err()
	}
}

// LastPongAgeMs returns the age in milliseconds of the most recent Pong (or
// most recent inbound socket activity if no Pong has arrived yet), or -1 if none recorded.
func (c *Conn) LastPongAgeMs() int64 {
	if v := c.lastPong.Load(); v != 0 {
		return max(0, time.Since(time.Unix(0, v)).Milliseconds())
	}
	if v := c.lastRecv.Load(); v != 0 {
		return max(0, time.Since(time.Unix(0, v)).Milliseconds())
	}
	if v := c.lastIO.Load(); v != 0 {
		return max(0, time.Since(time.Unix(0, v)).Milliseconds())
	}
	return -1
}

func (c *Conn) lastPongTime() time.Time {
	v := c.lastPong.Load()
	if v == 0 {
		return time.Time{}
	}
	return time.Unix(0, v)
}

func (c *Conn) Send(ctx context.Context, f proto.Frame) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	b, err := f.Encode()
	if err != nil {
		return err
	}
	select {
	case c.writeSlot <- struct{}{}:
		defer func() { <-c.writeSlot }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(defaultWriteTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := c.ws.SetWriteDeadline(deadline); err != nil {
		return err
	}
	// A failed or interrupted WebSocket data write makes the connection
	// unusable. Close to unblock concurrent readers as well.
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	err = c.ws.WriteMessage(websocket.BinaryMessage, b)
	stop()
	if err != nil {
		_ = c.Close()
		if ctx.Err() != nil {
			return ctx.Err()
		}
	} else {
		c.lastIO.Store(time.Now().UnixNano())
	}
	return err
}

var errNotBinary = errors.New("wss: unexpected non-binary frame")

func (c *Conn) Recv(ctx context.Context) (proto.Frame, error) {
	if ctx.Err() != nil {
		return proto.Frame{}, ctx.Err()
	}
	deadline, _ := ctx.Deadline()
	if err := c.ws.SetReadDeadline(deadline); err != nil {
		return proto.Frame{}, err
	}
	// A deadline stops even an in-progress ReadMessage while leaving the
	// write side available for any final error frame.
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = c.ws.UnderlyingConn().SetReadDeadline(time.Now())
		close(interrupted)
	})
	mt, reader, err := c.ws.NextReader()
	var data []byte
	if err == nil {
		if mt != websocket.BinaryMessage {
			err = errNotBinary
		} else {
			data, err = io.ReadAll(activityReader{reader: reader, lastIO: &c.lastIO, lastRecv: &c.lastRecv})
		}
	}
	if !stop() {
		<-interrupted
	}
	if err != nil {
		if ctx.Err() != nil {
			return proto.Frame{}, ctx.Err()
		}
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return proto.Frame{}, context.DeadlineExceeded
		}
		return proto.Frame{}, err
	}
	return proto.Decode(data)
}

type activityReader struct {
	reader   io.Reader
	lastIO   *atomic.Int64
	lastRecv *atomic.Int64
}

func (r activityReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if n > 0 {
		now := time.Now().UnixNano()
		r.lastIO.Store(now)
		if r.lastRecv != nil {
			r.lastRecv.Store(now)
		}
	}
	return n, err
}

func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closedCh)
		if c.kaStop != nil {
			close(c.kaStop)
		}
		c.closeErr = c.ws.Close()
	})
	return c.closeErr
}

func (c *Conn) PeerIdentity() transport.Identity { return c.identity }
