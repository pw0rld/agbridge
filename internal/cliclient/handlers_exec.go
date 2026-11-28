package cliclient

import (
	"bytes"
	"context"
	"fmt"

	"github.com/pw0rld/agbridge/internal/errcode"
	"github.com/pw0rld/agbridge/internal/execproto"
	"github.com/pw0rld/agbridge/internal/proto"
)

// ExecRequest describes a command invocation on the target daemon.
type ExecRequest struct {
	Cmd       string
	Args      []string
	Cwd       string
	Env       map[string]string
	TimeoutMs int
}

// ExecResult contains the buffered output and exit status of a remote command.
type ExecResult struct {
	Stdout     []byte
	Stderr     []byte
	ExitCode   int
	DurationMs int
	TimedOut   bool
	Truncated  bool
	DroppedEnv []string
}

// Exec runs a remote command on the daemon and returns a typed ExecResult.
func (r *Router) Exec(ctx context.Context, req ExecRequest) (ExecResult, error) {
	if req.Cmd == "" {
		return ExecResult{}, errcode.New("bad_payload", "cmd is required")
	}
	emit := EmitterFromContext(ctx)
	reqID := newReqID()
	wireReq := execproto.ExecRequest{
		Cmd:       req.Cmd,
		Args:      req.Args,
		Cwd:       req.Cwd,
		Env:       req.Env,
		TimeoutMs: req.TimeoutMs,
	}
	reqJSON, err := wireReq.Encode()
	if err != nil {
		return ExecResult{}, errcode.New("bad_payload", err.Error())
	}

	ch := r.registerCall(reqID)
	defer r.unregisterCall(reqID)

	if err := r.sendInner(ctx, proto.Frame{Type: proto.FrameTypeExecRequest, ReqID: reqID, Payload: reqJSON}); err != nil {
		return ExecResult{}, networkError(err)
	}

	var stdout, stderr bytes.Buffer
	var truncated bool
	for {
		select {
		case <-ctx.Done():
			return ExecResult{}, requestContextError(ctx)
		case f, ok := <-ch:
			if !ok {
				return ExecResult{}, r.closedCallError()
			}
			switch f.Type {
			case proto.FrameTypeExecChunk:
				c, err := execproto.DecodeExecChunk(f.Payload)
				if err != nil {
					return ExecResult{}, errcode.New("bad_payload", err.Error())
				}
				dst := &stdout
				if c.Stream == "stderr" {
					dst = &stderr
				}
				if int64(dst.Len())+int64(len(c.Data)) > maxBufferedOutput {
					truncated = true
					n := maxBufferedOutput - int64(dst.Len())
					if n > 0 {
						_, _ = dst.Write(c.Data[:int(n)])
					}
				} else {
					_, _ = dst.Write(c.Data)
				}
				emit(float64(stdout.Len()+stderr.Len()), nil, string(c.Data))
			case proto.FrameTypeExecComplete:
				c, err := execproto.DecodeExecComplete(f.Payload)
				if err != nil {
					return ExecResult{}, errcode.New("bad_payload", err.Error())
				}
				res := ExecResult{
					Stdout:     stdout.Bytes(),
					Stderr:     stderr.Bytes(),
					ExitCode:   c.ExitCode,
					DurationMs: c.DurationMs,
					TimedOut:   c.TimedOut,
					Truncated:  c.Truncated || truncated,
					DroppedEnv: c.DroppedEnv,
				}
				if c.TimedOut {
					return res, errcode.New("exec_timeout", "subprocess exceeded timeout_ms")
				}
				return res, nil
			case proto.FrameTypeError:
				return ExecResult{}, toolFrameError("exec", f)
			default:
				return ExecResult{}, errcode.New("protocol_error", fmt.Sprintf("unexpected frame %d", f.Type))
			}
		}
	}
}
