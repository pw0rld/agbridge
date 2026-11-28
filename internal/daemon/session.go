package daemon

import (
	"context"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/e2e"
	"github.com/pw0rld/agbridge/internal/fileproto"
	"github.com/pw0rld/agbridge/internal/proto"
	"github.com/pw0rld/agbridge/internal/streamproto"
	"github.com/pw0rld/agbridge/internal/tools"
	"github.com/pw0rld/agbridge/internal/transport/wss"
)

const (
	// FileChunkIdleTimeout bounds how long an upload/write consumer waits for
	// the next inbound chunk before aborting the transfer.
	FileChunkIdleTimeout = time.Minute

	// DefaultChunkDeliverTimeout bounds how long the connection reader waits on
	// a full writeSlot buffer before aborting that stalled transfer (S-7).
	DefaultChunkDeliverTimeout = 2 * time.Second

	// DefaultStreamDeliverTimeout bounds how long the connection reader waits
	// on a full streamSlot buffer before aborting that stalled stream (S-7).
	DefaultStreamDeliverTimeout = 2 * time.Second

	// DefaultPingSendTimeout bounds async Pong responses so stalled transport
	// writes cannot accumulate goroutines.
	DefaultPingSendTimeout = 5 * time.Second

	defaultWriteBufferCap  = 32
	defaultStreamBufferCap = 128
	maxConcurrentPings     = 16
	leaseDrainTimeout      = 2 * time.Second
)

// errNoConn is returned by sendInner when State has no attached transport
// connection (for example in unit tests without a WSS peer).
var errNoConn = errors.New("daemon: no active transport connection")

// SessionOptions configures a single gateway WebSocket connection session.
type SessionOptions struct {
	E2E                  *E2EDeps
	Lifecycle            bool
	BgRegistry           *tools.BgRegistry
	Version              string
	MaxFileBytes         int64
	StreamOptions        tools.StreamOptions
	ChunkDeliverTimeout  time.Duration
	StreamDeliverTimeout time.Duration
	PingSendTimeout      time.Duration
	Stderr               io.Writer

	// SendOverride intercepts outgoing inner frames when non-nil (for tests).
	SendOverride func(ctx context.Context, inner proto.Frame) error
}

// State holds the isolated runtime state of one bridge lease on a daemon
// connection. Security policy fields (cfg and e2e) are set at lease creation
// and are never mutated by any frame handler (invariant I1).
type State struct {
	ctx      context.Context
	cancel   context.CancelFunc
	connCtx  context.Context
	requests sync.WaitGroup
	started  bool // only accessed by the connection reader goroutine
	cfg      *config.DaemonConfig
	conn     *wss.Conn
	e2e      *E2EDeps // nil when e2e_mode == "disabled"
	bgReg    *tools.BgRegistry

	version              string
	fileCap              int64
	streamOpts           tools.StreamOptions
	chunkDeliverTimeout  time.Duration
	streamDeliverTimeout time.Duration
	pingSendTimeout      time.Duration
	pingSem              chan struct{}
	stderr               io.Writer
	sendOverride         func(ctx context.Context, inner proto.Frame) error

	mu      sync.Mutex
	writes  map[string]*writeSlot
	streams map[string]*streamSlot

	// Active E2E session for this lease.
	sessionMu sync.Mutex
	session   *e2e.Session
	sessionID [8]byte

	// sendMu serializes Encrypt + WSS Send so nonce consumption matches wire
	// order. noise.CipherState.Encrypt is not concurrent-safe, and encrypting
	// outside the WSS write lock would allow goroutines to reorder ciphertexts
	// on the wire and permanently desync the receiver's monotone counter.
	sendMu sync.Mutex
}

// NewState constructs an isolated lease State for unit tests or custom session
// harnesses.
func NewState(parent context.Context, cfg *config.DaemonConfig, conn *wss.Conn, deps *E2EDeps) *State {
	return newStateWithOptions(parent, cfg, conn, SessionOptions{E2E: deps})
}

func newStateWithOptions(connCtx context.Context, cfg *config.DaemonConfig, conn *wss.Conn, opts SessionOptions) *State {
	if connCtx == nil {
		connCtx = context.Background()
	}
	if cfg == nil {
		cfg = &config.DaemonConfig{}
	}
	ctx, stop := context.WithCancel(connCtx)
	bgReg := opts.BgRegistry
	if bgReg == nil {
		bgReg = tools.NewBgRegistry()
	}
	chunkWait := opts.ChunkDeliverTimeout
	if chunkWait == 0 {
		chunkWait = DefaultChunkDeliverTimeout
	}
	streamWait := opts.StreamDeliverTimeout
	if streamWait == 0 {
		streamWait = DefaultStreamDeliverTimeout
	}
	pingWait := opts.PingSendTimeout
	if pingWait <= 0 {
		pingWait = DefaultPingSendTimeout
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	return &State{
		ctx:                  ctx,
		cancel:               stop,
		connCtx:              connCtx,
		cfg:                  cfg,
		conn:                 conn,
		e2e:                  opts.E2E,
		bgReg:                bgReg,
		version:              opts.Version,
		fileCap:              opts.MaxFileBytes,
		streamOpts:           opts.StreamOptions,
		chunkDeliverTimeout:  chunkWait,
		streamDeliverTimeout: streamWait,
		pingSendTimeout:      pingWait,
		pingSem:              make(chan struct{}, maxConcurrentPings),
		stderr:               stderr,
		sendOverride:         opts.SendOverride,
		writes:               make(map[string]*writeSlot),
		streams:              make(map[string]*streamSlot),
	}
}

// RunSession receives frames on the daemon's persistent gateway connection
// using default session options. When called directly without Runner.Run, a
// connection-scoped BgRegistry is created and cleaned up on disconnect.
func RunSession(parent context.Context, conn *wss.Conn, cfg *config.DaemonConfig, deps *E2EDeps, lifecycle bool) {
	RunSessionWithOptions(parent, conn, cfg, SessionOptions{
		E2E:       deps,
		Lifecycle: lifecycle,
	})
}

// RunSessionWithOptions receives frames on the daemon's persistent gateway
// connection. Each negotiated bridge lease gets its own context, slot maps,
// and Noise session while sharing opts.BgRegistry across reconnects when
// supplied by Runner.Run.
func RunSessionWithOptions(parent context.Context, conn *wss.Conn, cfg *config.DaemonConfig, opts SessionOptions) {
	connCtx, cancel := context.WithCancel(parent)
	defer cancel()
	defer conn.Close()

	if opts.BgRegistry == nil {
		localBg := tools.NewBgRegistry()
		defer localBg.KillAll()
		opts.BgRegistry = localBg
	}

	newLease := func() *State {
		return newStateWithOptions(connCtx, cfg, conn, opts)
	}

	var active *State
	var leaseID string
	if !opts.Lifecycle {
		active = newLease()
	}
	defer func() {
		if active != nil {
			_ = active.drain()
		}
	}()

	for {
		f, err := conn.Recv(connCtx)
		if err != nil {
			return
		}
		switch f.Type {
		case proto.FrameTypeSessionStart:
			if !opts.Lifecycle || active != nil || f.ReqID == "" {
				return
			}
			active, leaseID = newLease(), f.ReqID
		case proto.FrameTypeSessionEnd:
			if !opts.Lifecycle || active == nil || f.ReqID != leaseID {
				return
			}
			if err := active.drain(); err != nil {
				return
			}
			if err := conn.Send(connCtx, proto.Frame{Type: proto.FrameTypeSessionEndAck, ReqID: leaseID}); err != nil {
				return
			}
			active = nil
			leaseID = ""
		case proto.FrameTypeNoiseInit:
			if active == nil {
				continue
			}
			candidate := active
			if !opts.Lifecycle {
				candidate = newLease()
			}
			response, accepted := candidate.prepareNoise(f)
			if !opts.Lifecycle {
				if accepted {
					if err := active.drain(); err != nil {
						candidate.closeAllSlots()
						return
					}
					active = candidate
				} else {
					candidate.closeAllSlots()
				}
			}
			if err := conn.Send(connCtx, response); err != nil {
				return
			}
		case proto.FrameTypeRoute:
			if active == nil {
				continue
			}
			innerBytes, err := active.unwrapRoute(f.Payload)
			if err != nil {
				continue
			}
			inner, err := proto.Decode(innerBytes)
			if err != nil {
				continue
			}
			active.started = true
			active.dispatch(active.ctx, inner)
		}
	}
}

// closeAllSlots cancels the lease context and explicitly closes/cancels all
// active file-transfer and port_forward stream slots so no TCP socket or
// partial upload goroutine lingers after SessionEnd or disconnect.
func (s *State) closeAllSlots() {
	if s.cancel != nil {
		s.cancel()
	}
	s.mu.Lock()
	writes := make([]*writeSlot, 0, len(s.writes))
	for id, w := range s.writes {
		delete(s.writes, id)
		writes = append(writes, w)
	}
	streams := make([]*streamSlot, 0, len(s.streams))
	for id, st := range s.streams {
		delete(s.streams, id)
		streams = append(streams, st)
	}
	s.mu.Unlock()

	for _, w := range writes {
		if w.cancel != nil {
			w.cancel()
		}
		w.closeDone()
	}
	for _, st := range streams {
		if st.cancel != nil {
			st.cancel()
		}
	}
}

// drain cancels this lease's handlers and active slots, then waits briefly for
// their cleanup before acknowledging SessionEnd or granting a new session.
func (s *State) drain() error {
	s.closeAllSlots()
	baseCtx := s.connCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	// Use context.WithoutCancel when connCtx is already cancelled (e.g. on WS
	// disconnect) so handlers still get a brief window to close files/sockets,
	// while respecting leaseDrainTimeout.
	waitBase := baseCtx
	if waitBase.Err() != nil {
		waitBase = context.Background()
	}
	ctx, cancel := context.WithTimeout(waitBase, leaseDrainTimeout)
	defer cancel()
	done := make(chan struct{})
	go func() {
		s.requests.Wait()
		close(done)
	}()
	select {
	case <-ctx.Done():
		if baseCtx.Err() != nil {
			return baseCtx.Err()
		}
		return ctx.Err()
	case <-done:
		return nil
	}
}

// dispatch routes an unwrapped inner frame to its tool handler without ever
// blocking indefinitely on the connection reader goroutine or mutating s.cfg /
// s.e2e policy state (invariants I1 and S-7).
func (s *State) dispatch(ctx context.Context, inner proto.Frame) {
	switch inner.Type {
	case proto.FrameTypePing:
		s.replyPingAsync(ctx, inner.ReqID)
	case proto.FrameTypeExecRequest:
		s.requests.Go(func() { s.handleExec(ctx, inner) })
	case proto.FrameTypeFileReadRequest:
		s.requests.Go(func() { s.handleRead(ctx, inner) })
	case proto.FrameTypeFileWriteRequest:
		if slot := s.beginWrite(ctx, inner.ReqID); slot != nil {
			s.requests.Go(func() { s.handleWrite(slot.ctx, inner, slot) })
		}
	case proto.FrameTypeFileEditRequest:
		s.requests.Go(func() { s.handleEdit(ctx, inner) })
	case proto.FrameTypeListDirRequest:
		s.requests.Go(func() { s.handleListDir(ctx, inner) })
	case proto.FrameTypeStatRequest:
		s.requests.Go(func() { s.handleStat(ctx, inner) })
	case proto.FrameTypeUploadRequest:
		req, err := fileproto.DecodeUploadRequest(inner.Payload)
		if err != nil {
			s.requests.Go(func() { s.emitFileComplete(ctx, inner.ReqID, fileproto.FileComplete{Err: "bad_payload"}) })
			return
		}
		var slot *writeSlot
		callCtx := ctx
		if req.Source == "chunks" {
			slot = s.beginWrite(ctx, inner.ReqID)
			if slot == nil {
				return
			}
			callCtx = slot.ctx
		}
		s.requests.Go(func() { s.handleUpload(callCtx, inner.ReqID, req, slot) })
	case proto.FrameTypeDownloadRequest:
		s.requests.Go(func() { s.handleDownload(ctx, inner) })
	case proto.FrameTypeBgExecRequest:
		s.requests.Go(func() { s.handleBgExec(ctx, inner) })
	case proto.FrameTypeSearchRequest:
		s.requests.Go(func() { s.handleSearch(ctx, inner) })
	case proto.FrameTypeCapabilitiesRequest:
		s.requests.Go(func() { s.handleCapabilities(ctx, inner) })
	case proto.FrameTypeFileChunk:
		s.deliverFileChunk(ctx, inner)
	case proto.FrameTypeStreamOpen:
		req, err := streamproto.DecodeStreamOpen(inner.Payload)
		if err != nil {
			if inner.ReqID != "" {
				errMsg := err.Error()
				s.requests.Go(func() { _ = s.sendInner(ctx, errorFrame(inner.ReqID, "bad_payload", errMsg)) })
			}
			return
		}
		if req.StreamID == "" {
			reqID := inner.ReqID
			s.requests.Go(func() {
				ackPayload, _ := (streamproto.StreamAck{StreamID: reqID, Ok: false, Err: "bad_payload"}).Encode()
				_ = s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeStreamAck, ReqID: reqID, Payload: ackPayload})
			})
			return
		}
		slot, streamCtx := s.beginStream(ctx, req.StreamID)
		if slot == nil {
			// Duplicate StreamID on the same session: reject without touching
			// the existing active stream (S-13).
			reqID := inner.ReqID
			if reqID == "" {
				reqID = req.StreamID
			}
			streamID := req.StreamID
			s.requests.Go(func() {
				ackPayload, _ := (streamproto.StreamAck{StreamID: streamID, Ok: false, Err: "duplicate_stream"}).Encode()
				_ = s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeStreamAck, ReqID: reqID, Payload: ackPayload})
			})
			return
		}
		s.requests.Go(func() { s.handleStreamOpen(streamCtx, req, slot) })
	case proto.FrameTypeStreamData:
		s.deliverStreamData(ctx, inner)
	case proto.FrameTypeStreamClose:
		s.closeStream(inner.ReqID)
	}
}

// sendInner serializes, optionally AEAD-encrypts, and sends an inner frame on
// the persistent WSS connection under sendMu. Returns any encoding, context,
// encryption, or transport write error so streaming callers (e.g. port_forward)
// can terminate cleanly on broken writes (S-13).
func (s *State) sendInner(ctx context.Context, inner proto.Frame) error {
	if s.sendOverride != nil {
		return s.sendOverride(ctx, inner)
	}
	encoded, err := inner.Encode()
	if err != nil {
		return err
	}

	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if s.conn == nil {
		return errNoConn
	}

	s.sessionMu.Lock()
	sess := s.session
	sid := s.sessionID
	s.sessionMu.Unlock()

	var payload []byte
	if sess != nil {
		ct, err := sess.Encrypt(sid[:], encoded)
		if err != nil {
			return err
		}
		payload = make([]byte, 8+len(ct))
		copy(payload, sid[:])
		copy(payload[8:], ct)
	} else {
		payload = encoded
	}
	sendCtx := s.connCtx
	if sendCtx == nil {
		sendCtx = ctx
	}
	return s.conn.Send(sendCtx, proto.Frame{Type: proto.FrameTypeRoute, Payload: payload})
}
