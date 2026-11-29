package daemon

import (
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pw0rld/agbridge/internal/bgproto"
	"github.com/pw0rld/agbridge/internal/capabilities"
	"github.com/pw0rld/agbridge/internal/execproto"
	"github.com/pw0rld/agbridge/internal/fileproto"
	"github.com/pw0rld/agbridge/internal/fsproto"
	"github.com/pw0rld/agbridge/internal/proto"
	"github.com/pw0rld/agbridge/internal/searchproto"
	"github.com/pw0rld/agbridge/internal/streamproto"
	"github.com/pw0rld/agbridge/internal/tools"
)

type writeSlot struct {
	ctx       context.Context
	cancel    context.CancelFunc
	inbound   chan fileproto.FileChunk
	done      chan struct{}
	closeOnce sync.Once
	aborted   atomic.Bool
}

func (slot *writeSlot) closeDone() {
	slot.closeOnce.Do(func() {
		close(slot.done)
	})
}

func (slot *writeSlot) nextChunk(ctx context.Context, timeout time.Duration) (fileproto.FileChunk, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case c := <-slot.inbound:
		return c, nil
	case <-ctx.Done():
		return fileproto.FileChunk{}, ctx.Err()
	case <-timer.C:
		return fileproto.FileChunk{}, context.DeadlineExceeded
	}
}

type streamSlot struct {
	ctx     context.Context
	cancel  context.CancelFunc
	inbound chan streamproto.StreamData
	aborted atomic.Bool
}

func (s *State) maxFileBytes() int64 {
	if s.fileCap > 0 {
		return s.fileCap
	}
	return MaxFileBytes
}

// replyPingAsync dispatches FrameTypePong off the connection reader goroutine
// with a bounded concurrency slot and timeout so a contended write lock or
// slow network cannot stall conn.Recv (S-7).
func (s *State) replyPingAsync(ctx context.Context, reqID string) {
	if s.pingSem != nil {
		select {
		case s.pingSem <- struct{}{}:
		default:
			// Already maxConcurrentPings Pong writes queued; drop flood ping
			// rather than spawning unbounded goroutines or blocking conn.Recv.
			return
		}
	}
	timeout := s.pingSendTimeout
	if timeout <= 0 {
		timeout = DefaultPingSendTimeout
	}
	s.requests.Go(func() {
		if s.pingSem != nil {
			defer func() { <-s.pingSem }()
		}
		pingCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		_ = s.sendInner(pingCtx, proto.Frame{Type: proto.FrameTypePong, ReqID: reqID})
	})
}

func (s *State) handleExec(ctx context.Context, inner proto.Frame) {
	req, err := execproto.DecodeExecRequest(inner.Payload)
	if err != nil {
		_ = s.sendInner(ctx, errorFrame(inner.ReqID, "bad_payload", err.Error()))
		return
	}
	onChunk := func(c execproto.ExecChunk) {
		chunkPayload, _ := c.Encode()
		_ = s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeExecChunk, ReqID: inner.ReqID, Payload: chunkPayload})
	}
	complete, runErr := tools.Exec(ctx, req, s.cfg.ExecEnabled, s.cfg.EnvAllowlist, onChunk)
	if runErr != nil {
		code := "exec_failed"
		detail := runErr.Error()
		if errors.Is(runErr, tools.ErrExecDisabled) {
			code = "tool_forbidden"
			detail = "exec disabled on this daemon"
		}
		_ = s.sendInner(ctx, errorFrame(inner.ReqID, code, detail))
		return
	}
	completePayload, _ := complete.Encode()
	_ = s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeExecComplete, ReqID: inner.ReqID, Payload: completePayload})
}

func (s *State) handleCapabilities(ctx context.Context, inner proto.Frame) {
	hostname, _ := os.Hostname()
	caps := capabilities.Capabilities{
		DaemonName:        s.cfg.DaemonName,
		DaemonHostname:    hostname,
		ExecEnabled:       s.cfg.ExecEnabled,
		EnvAllowlist:      append([]string{}, s.cfg.EnvAllowlist...),
		ForbiddenPorts:    append([]int{}, s.cfg.ForbiddenPorts...),
		MaxFileBytes:      s.maxFileBytes(),
		AgbridgeVersion:   s.version,
		DefaultWorkingDir: EffectiveDefaultWorkingDir(s.cfg),
	}
	payload, _ := caps.Encode()
	_ = s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeCapabilitiesResponse, ReqID: inner.ReqID, Payload: payload})
}

func (s *State) handleListDir(ctx context.Context, inner proto.Frame) {
	req, err := fsproto.DecodeListDirRequest(inner.Payload)
	if err != nil {
		payload, _ := fsproto.ListDirResponse{Err: "bad_payload"}.Encode()
		_ = s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeListDirResponse, ReqID: inner.ReqID, Payload: payload})
		return
	}
	resp := tools.ListDirectoryContext(ctx, req)
	payload, _ := resp.Encode()
	_ = s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeListDirResponse, ReqID: inner.ReqID, Payload: payload})
}

func (s *State) handleStat(ctx context.Context, inner proto.Frame) {
	req, err := fsproto.DecodeStatRequest(inner.Payload)
	if err != nil {
		payload, _ := fsproto.StatResponse{Err: "bad_payload"}.Encode()
		_ = s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeStatResponse, ReqID: inner.ReqID, Payload: payload})
		return
	}
	resp := tools.Stat(req)
	payload, _ := resp.Encode()
	_ = s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeStatResponse, ReqID: inner.ReqID, Payload: payload})
}

func (s *State) handleUpload(ctx context.Context, reqID string, req fileproto.UploadRequest, slot *writeSlot) {
	var complete fileproto.FileComplete
	switch req.Source {
	case "chunks":
		next := func() (fileproto.FileChunk, error) {
			return slot.nextChunk(ctx, FileChunkIdleTimeout)
		}
		complete, _ = tools.UploadChunks(ctx, req, next)
		s.endWrite(reqID, slot)
		if slot.aborted.Load() {
			return
		}
	case "url":
		complete, _ = tools.UploadURL(ctx, req)
	default:
		complete = fileproto.FileComplete{
			Err:       "bad_payload",
			ErrDetail: "source must be 'chunks' or 'url', got " + req.Source,
		}
	}
	s.emitFileComplete(s.ctxOr(ctx), reqID, complete)
}

func (s *State) handleDownload(ctx context.Context, inner proto.Frame) {
	req, err := fileproto.DecodeDownloadRequest(inner.Payload)
	if err != nil {
		s.emitFileComplete(ctx, inner.ReqID, fileproto.FileComplete{Err: "bad_payload"})
		return
	}
	rdReq := fileproto.FileReadRequest{Path: req.SrcPath, Offset: req.Offset, Limit: req.Limit}
	onChunk := func(c fileproto.FileChunk) {
		payload, _ := c.Encode()
		_ = s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeFileChunk, ReqID: inner.ReqID, Payload: payload})
	}
	complete, _ := tools.ReadFile(ctx, rdReq, tools.UploadMaxBytes, onChunk)
	s.emitFileComplete(ctx, inner.ReqID, complete)
}

func (s *State) handleSearch(ctx context.Context, inner proto.Frame) {
	req, err := searchproto.DecodeSearchRequest(inner.Payload)
	if err != nil {
		payload, _ := searchproto.SearchResponse{Err: "bad_payload"}.Encode()
		_ = s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeSearchResponse, ReqID: inner.ReqID, Payload: payload})
		return
	}
	resp := tools.SearchContext(ctx, req)
	payload, _ := resp.Encode()
	_ = s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeSearchResponse, ReqID: inner.ReqID, Payload: payload})
}

func (s *State) handleBgExec(ctx context.Context, inner proto.Frame) {
	req, err := bgproto.DecodeBgExecRequest(inner.Payload)
	if err != nil {
		payload, _ := bgproto.BgExecResponse{Action: "unknown", Err: "bad_payload"}.Encode()
		_ = s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeBgExecResponse, ReqID: inner.ReqID, Payload: payload})
		return
	}
	if !s.cfg.ExecEnabled {
		action := req.Action
		if action == "" {
			action = "unknown"
		}
		resp := bgproto.BgExecResponse{
			Action:    action,
			Err:       "tool_forbidden",
			ErrDetail: "exec disabled on this daemon",
		}
		payload, _ := resp.Encode()
		_ = s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeBgExecResponse, ReqID: inner.ReqID, Payload: payload})
		return
	}
	var resp bgproto.BgExecResponse
	switch req.Action {
	case "start":
		resp = s.bgReg.StartBg(req, s.cfg.ExecEnabled, s.cfg.EnvAllowlist)
	case "status":
		resp = s.bgReg.Status(req)
	case "logs":
		resp = s.bgReg.Logs(req)
	case "kill":
		resp = s.bgReg.Kill(req)
	case "list":
		resp = s.bgReg.List()
	default:
		resp = bgproto.BgExecResponse{
			Action:    req.Action,
			Err:       "bad_payload",
			ErrDetail: "action must be start|status|logs|kill|list",
		}
	}
	payload, _ := resp.Encode()
	_ = s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeBgExecResponse, ReqID: inner.ReqID, Payload: payload})
}

func (s *State) handleEdit(ctx context.Context, inner proto.Frame) {
	req, err := fileproto.DecodeFileEditRequest(inner.Payload)
	if err != nil {
		s.emitFileComplete(ctx, inner.ReqID, fileproto.FileComplete{Err: "bad_payload"})
		return
	}
	complete, _ := tools.EditFile(ctx, req, s.maxFileBytes())
	s.emitFileComplete(ctx, inner.ReqID, complete)
}

func (s *State) handleRead(ctx context.Context, inner proto.Frame) {
	req, err := fileproto.DecodeFileReadRequest(inner.Payload)
	if err != nil {
		s.emitFileComplete(ctx, inner.ReqID, fileproto.FileComplete{Err: "bad_payload"})
		return
	}
	onChunk := func(c fileproto.FileChunk) {
		payload, _ := c.Encode()
		_ = s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeFileChunk, ReqID: inner.ReqID, Payload: payload})
	}
	complete, _ := tools.ReadFile(ctx, req, s.maxFileBytes(), onChunk)
	s.emitFileComplete(ctx, inner.ReqID, complete)
}

func (s *State) ctxOr(fallback context.Context) context.Context {
	if s.ctx != nil {
		return s.ctx
	}
	if fallback != nil {
		return fallback
	}
	return context.Background()
}

func (s *State) beginWrite(parent context.Context, reqID string) *writeSlot {
	if parent == nil {
		parent = s.ctxOr(nil)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writes == nil {
		s.writes = make(map[string]*writeSlot)
	}
	if s.writes[reqID] != nil {
		return nil
	}
	slotCtx, cancel := context.WithCancel(parent)
	slot := &writeSlot{
		ctx:     slotCtx,
		cancel:  cancel,
		inbound: make(chan fileproto.FileChunk, defaultWriteBufferCap),
		done:    make(chan struct{}),
	}
	s.writes[reqID] = slot
	return slot
}

func (s *State) endWrite(reqID string, slot *writeSlot) {
	if slot.cancel != nil {
		slot.cancel()
	}
	slot.closeDone()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writes[reqID] == slot {
		delete(s.writes, reqID)
	}
}

func (s *State) abortWrite(leaseCtx context.Context, reqID string, slot *writeSlot, code, detail string) {
	if !slot.aborted.CompareAndSwap(false, true) {
		return
	}
	s.endWrite(reqID, slot)
	sendCtx := s.ctxOr(leaseCtx)
	s.requests.Go(func() {
		_ = s.sendInner(sendCtx, errorFrame(reqID, code, detail))
	})
}

func (s *State) handleWrite(ctx context.Context, inner proto.Frame, slot *writeSlot) {
	req, err := fileproto.DecodeFileWriteRequest(inner.Payload)
	if err != nil {
		s.endWrite(inner.ReqID, slot)
		s.emitFileComplete(s.ctxOr(ctx), inner.ReqID, fileproto.FileComplete{Err: "bad_payload"})
		return
	}
	next := func() (fileproto.FileChunk, error) {
		return slot.nextChunk(ctx, FileChunkIdleTimeout)
	}
	complete, _ := tools.WriteFile(ctx, req, s.maxFileBytes(), next)
	s.endWrite(inner.ReqID, slot)
	if slot.aborted.Load() {
		return
	}
	s.emitFileComplete(s.ctxOr(ctx), inner.ReqID, complete)
}

func (s *State) emitFileComplete(ctx context.Context, reqID string, c fileproto.FileComplete) {
	payload, _ := c.Encode()
	_ = s.sendInner(ctx, proto.Frame{Type: proto.FrameTypeFileComplete, ReqID: reqID, Payload: payload})
}

// deliverFileChunk pushes an inbound chunk to an active write/upload slot. If
// the slot's buffer remains full beyond chunkDeliverTimeout, only that stalled
// slot is cancelled and aborted asynchronously so conn.Recv never suffers
// head-of-line blocking or SessionEnd deadlock (S-7).
func (s *State) deliverFileChunk(ctx context.Context, inner proto.Frame) {
	s.mu.Lock()
	slot, ok := s.writes[inner.ReqID]
	s.mu.Unlock()
	if !ok {
		return
	}
	c, err := fileproto.DecodeFileChunk(inner.Payload)
	if err != nil {
		return
	}

	// Fast non-blocking path without timer allocation.
	select {
	case slot.inbound <- c:
		return
	case <-slot.done:
		return
	case <-slot.ctx.Done():
		return
	case <-ctx.Done():
		return
	default:
	}

	wait := s.chunkDeliverTimeout
	if wait == 0 {
		wait = DefaultChunkDeliverTimeout
	}
	if wait < 0 {
		s.abortWrite(ctx, inner.ReqID, slot, "write_stalled", "transfer consumer stalled; aborting slot to prevent head-of-line blocking")
		return
	}

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case slot.inbound <- c:
	case <-slot.done:
	case <-slot.ctx.Done():
	case <-ctx.Done():
	case <-timer.C:
		s.abortWrite(ctx, inner.ReqID, slot, "write_stalled", "transfer consumer stalled; aborting slot to prevent head-of-line blocking")
	}
}

func (s *State) beginStream(parent context.Context, streamID string) (*streamSlot, context.Context) {
	if streamID == "" {
		return nil, nil
	}
	if parent == nil {
		parent = s.ctxOr(nil)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streams == nil {
		s.streams = make(map[string]*streamSlot)
	}
	if s.streams[streamID] != nil {
		return nil, nil
	}
	ctx, cancel := context.WithCancel(parent)
	slot := &streamSlot{
		ctx:     ctx,
		cancel:  cancel,
		inbound: make(chan streamproto.StreamData, defaultStreamBufferCap),
	}
	s.streams[streamID] = slot
	return slot, ctx
}

func (s *State) endStream(streamID string, slot *streamSlot) {
	if slot.cancel != nil {
		slot.cancel()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streams[streamID] == slot {
		delete(s.streams, streamID)
	}
}

func (s *State) abortStream(leaseCtx context.Context, streamID string, slot *streamSlot, code, detail string) {
	if !slot.aborted.CompareAndSwap(false, true) {
		return
	}
	s.endStream(streamID, slot)
	sendCtx := s.ctxOr(leaseCtx)
	s.requests.Go(func() {
		_ = s.sendInner(sendCtx, errorFrame(streamID, code, detail))
	})
}

func (s *State) handleStreamOpen(ctx context.Context, req streamproto.StreamOpen, slot *streamSlot) {
	defer s.endStream(req.StreamID, slot)
	sender := func(f proto.Frame) error {
		return s.sendInner(ctx, f)
	}
	if err := tools.HandleStreamOpenWithOptions(ctx, req, s.cfg.ForbiddenPorts, slot.inbound, sender, s.streamOpts); err != nil {
		slot.cancel()
	}
}

// deliverStreamData pushes inbound stream bytes to an active port_forward
// stream. If the stream's buffer remains full beyond streamDeliverTimeout,
// that stalled stream is cancelled and aborted asynchronously so conn.Recv
// stays responsive to Ping and SessionEnd frames (S-7).
func (s *State) deliverStreamData(ctx context.Context, inner proto.Frame) {
	s.mu.Lock()
	slot, ok := s.streams[inner.ReqID]
	s.mu.Unlock()
	if !ok {
		return
	}
	d, err := streamproto.DecodeStreamData(inner.Payload)
	if err != nil {
		return
	}

	select {
	case slot.inbound <- d:
		return
	case <-slot.ctx.Done():
		return
	case <-ctx.Done():
		return
	default:
	}

	wait := s.streamDeliverTimeout
	if wait == 0 {
		wait = DefaultStreamDeliverTimeout
	}
	if wait < 0 {
		s.abortStream(ctx, inner.ReqID, slot, "stream_stalled", "stream consumer stalled; aborting stream to prevent head-of-line blocking")
		return
	}

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case slot.inbound <- d:
	case <-slot.ctx.Done():
	case <-ctx.Done():
	case <-timer.C:
		s.abortStream(ctx, inner.ReqID, slot, "stream_stalled", "stream consumer stalled; aborting stream to prevent head-of-line blocking")
	}
}

func (s *State) closeStream(streamID string) {
	s.mu.Lock()
	slot, ok := s.streams[streamID]
	if ok {
		delete(s.streams, streamID)
	}
	s.mu.Unlock()
	if ok && slot.cancel != nil {
		slot.cancel()
	}
}
