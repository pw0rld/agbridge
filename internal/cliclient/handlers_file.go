package cliclient

import (
	"context"
	"fmt"

	"github.com/pw0rld/agbridge/internal/errcode"
	"github.com/pw0rld/agbridge/internal/fileproto"
	"github.com/pw0rld/agbridge/internal/fsproto"
	"github.com/pw0rld/agbridge/internal/proto"
)

// ReadFileRequest asks the daemon to read a file (or byte slice of a file).
type ReadFileRequest struct {
	Path    string
	MaxSize int
	Offset  int64
	Limit   int64
}

// ReadFileResult carries the raw bytes and integrity metadata of a read file.
type ReadFileResult struct {
	Data   []byte
	Size   int64
	Sha256 string
}

// ReadFile reads a file from the daemon and returns its raw bytes, size, and SHA-256.
func (r *Router) ReadFile(ctx context.Context, req ReadFileRequest) (ReadFileResult, error) {
	if req.Path == "" {
		return ReadFileResult{}, errcode.New("bad_payload", "path is required")
	}
	reqID := newReqID()
	reqJSON, err := fileproto.FileReadRequest{
		Path:    req.Path,
		MaxSize: req.MaxSize,
		Offset:  req.Offset,
		Limit:   req.Limit,
	}.Encode()
	if err != nil {
		return ReadFileResult{}, errcode.New("bad_payload", err.Error())
	}

	ch := r.registerCall(reqID)
	defer r.unregisterCall(reqID)

	if err := r.sendInner(ctx, proto.Frame{Type: proto.FrameTypeFileReadRequest, ReqID: reqID, Payload: reqJSON}); err != nil {
		return ReadFileResult{}, networkError(err)
	}

	emit := EmitterFromContext(ctx)
	var bytesReceived int64
	var content []byte
	for {
		select {
		case <-ctx.Done():
			return ReadFileResult{}, requestContextError(ctx)
		case f, ok := <-ch:
			if !ok {
				return ReadFileResult{}, r.closedCallError()
			}
			switch f.Type {
			case proto.FrameTypeFileChunk:
				c, err := fileproto.DecodeFileChunk(f.Payload)
				if err != nil {
					return ReadFileResult{}, errcode.New("bad_payload", err.Error())
				}
				if int64(len(content))+int64(len(c.Data)) > maxBufferedOutput {
					return ReadFileResult{}, errcode.New("exceeds_max_size", "file exceeds 10 MB cap")
				}
				content = append(content, c.Data...)
				if len(c.Data) > 0 {
					bytesReceived += int64(len(c.Data))
					emit(float64(bytesReceived), nil, "")
				}
			case proto.FrameTypeFileComplete:
				c, err := fileproto.DecodeFileComplete(f.Payload)
				if err != nil {
					return ReadFileResult{}, errcode.New("bad_payload", "read_file: "+err.Error())
				}
				if c.Err != "" {
					msg := "read_file: " + c.Err
					if c.ErrDetail != "" {
						msg = msg + " (" + c.ErrDetail + ")"
					}
					return ReadFileResult{}, errcode.New(c.Err, msg)
				}
				if content == nil {
					content = []byte{}
				}
				return ReadFileResult{
					Data:   content,
					Size:   c.Size,
					Sha256: c.Sha256,
				}, nil
			case proto.FrameTypeError:
				return ReadFileResult{}, toolFrameError("read_file", f)
			default:
				return ReadFileResult{}, errcode.New("protocol_error", fmt.Sprintf("unexpected frame %d", f.Type))
			}
		}
	}
}

// WriteFileRequest asks the daemon to atomically write Data to Path.
type WriteFileRequest struct {
	Path string
	Data []byte
	Mode uint32
}

// WriteFileResult reports the committed size and SHA-256 of a written file.
type WriteFileResult struct {
	Size   int64
	Sha256 string
}

const writeChunkSize = 64 * 1024

// WriteFile writes a file on the daemon (up to 10 MiB inline cap).
func (r *Router) WriteFile(ctx context.Context, req WriteFileRequest) (WriteFileResult, error) {
	if req.Path == "" {
		return WriteFileResult{}, errcode.New("bad_payload", "path is required")
	}
	if int64(len(req.Data)) > maxBufferedOutput {
		return WriteFileResult{}, errcode.New("exceeds_max_size", "content exceeds 10 MB cap")
	}

	reqID := newReqID()
	ch := r.registerCall(reqID)
	defer r.unregisterCall(reqID)

	reqJSON, err := fileproto.FileWriteRequest{Path: req.Path, Mode: req.Mode}.Encode()
	if err != nil {
		return WriteFileResult{}, errcode.New("bad_payload", err.Error())
	}
	if err := r.sendInner(ctx, proto.Frame{Type: proto.FrameTypeFileWriteRequest, ReqID: reqID, Payload: reqJSON}); err != nil {
		return WriteFileResult{}, networkError(err)
	}

	if len(req.Data) == 0 {
		if err := r.sendFileChunk(ctx, reqID, fileproto.FileChunk{Eof: true}); err != nil {
			return WriteFileResult{}, networkError(err)
		}
	} else {
		for off := 0; off < len(req.Data); off += writeChunkSize {
			end := off + writeChunkSize
			if end > len(req.Data) {
				end = len(req.Data)
			}
			chunk := fileproto.FileChunk{Data: req.Data[off:end], Eof: end == len(req.Data)}
			if err := r.sendFileChunk(ctx, reqID, chunk); err != nil {
				return WriteFileResult{}, networkError(err)
			}
		}
	}

	for {
		select {
		case <-ctx.Done():
			return WriteFileResult{}, requestContextError(ctx)
		case f, ok := <-ch:
			if !ok {
				return WriteFileResult{}, r.closedCallError()
			}
			switch f.Type {
			case proto.FrameTypeFileComplete:
				c, err := fileproto.DecodeFileComplete(f.Payload)
				if err != nil {
					return WriteFileResult{}, errcode.New("bad_payload", "write_file: "+err.Error())
				}
				if c.Err != "" {
					msg := "write_file: " + c.Err
					if c.ErrDetail != "" {
						msg = msg + " (" + c.ErrDetail + ")"
					}
					return WriteFileResult{}, errcode.New(c.Err, msg)
				}
				return WriteFileResult{
					Size:   c.Size,
					Sha256: c.Sha256,
				}, nil
			case proto.FrameTypeError:
				return WriteFileResult{}, toolFrameError("write_file", f)
			}
		}
	}
}

// sendFileChunk wraps fileproto.FileChunk into a Route FrameTypeFileChunk
// frame and ships it via sendInner. Used by WriteFile and Upload.
func (r *Router) sendFileChunk(ctx context.Context, reqID string, c fileproto.FileChunk) error {
	payload, err := c.Encode()
	if err != nil {
		return err
	}
	return r.sendInner(ctx, proto.Frame{Type: proto.FrameTypeFileChunk, ReqID: reqID, Payload: payload})
}

// EditFileRequest asks the daemon to replace OldString with NewString in Path.
type EditFileRequest struct {
	Path       string
	OldString  string
	NewString  string
	ReplaceAll bool
}

// EditFileResult reports the resulting file size, SHA-256, and backup path.
type EditFileResult struct {
	Size       int64
	Sha256     string
	BackupPath string
}

// EditFile replaces OldString with NewString in the named file atomically.
func (r *Router) EditFile(ctx context.Context, req EditFileRequest) (EditFileResult, error) {
	if req.Path == "" {
		return EditFileResult{}, errcode.New("bad_payload", "path is required")
	}
	if req.OldString == "" {
		return EditFileResult{}, errcode.New("bad_payload", "old_string is required and must not be empty")
	}
	reqID := newReqID()
	reqJSON, err := fileproto.FileEditRequest{
		Path:       req.Path,
		OldString:  req.OldString,
		NewString:  req.NewString,
		ReplaceAll: req.ReplaceAll,
	}.Encode()
	if err != nil {
		return EditFileResult{}, errcode.New("bad_payload", err.Error())
	}

	ch := r.registerCall(reqID)
	defer r.unregisterCall(reqID)

	if err := r.sendInner(ctx, proto.Frame{Type: proto.FrameTypeFileEditRequest, ReqID: reqID, Payload: reqJSON}); err != nil {
		return EditFileResult{}, networkError(err)
	}

	select {
	case <-ctx.Done():
		return EditFileResult{}, requestContextError(ctx)
	case f, ok := <-ch:
		if !ok {
			return EditFileResult{}, r.closedCallError()
		}
		switch f.Type {
		case proto.FrameTypeFileComplete:
			c, err := fileproto.DecodeFileComplete(f.Payload)
			if err != nil {
				return EditFileResult{}, errcode.New("bad_payload", "edit_file: "+err.Error())
			}
			if c.Err != "" {
				msg := "edit_file: " + c.Err
				if c.ErrDetail != "" {
					msg = msg + " (" + c.ErrDetail + ")"
				}
				return EditFileResult{}, errcode.New(c.Err, msg)
			}
			return EditFileResult{
				Size:       c.Size,
				Sha256:     c.Sha256,
				BackupPath: c.BackupPath,
			}, nil
		case proto.FrameTypeError:
			return EditFileResult{}, toolFrameError("edit_file", f)
		default:
			return EditFileResult{}, errcode.New("protocol_error", fmt.Sprintf("unexpected frame %d", f.Type))
		}
	}
}

// StatRequest asks for metadata of a single path on the daemon.
type StatRequest struct {
	Path           string
	FollowSymlinks bool
}

// StatResult carries the resolved metadata entry for a single path.
type StatResult struct {
	Entry fsproto.DirEntry
}

// Stat returns metadata for a single path on the daemon.
func (r *Router) Stat(ctx context.Context, req StatRequest) (StatResult, error) {
	if req.Path == "" {
		return StatResult{}, errcode.New("bad_payload", "path is required")
	}
	reqID := newReqID()
	reqJSON, err := fsproto.StatRequest{
		Path:           req.Path,
		FollowSymlinks: req.FollowSymlinks,
	}.Encode()
	if err != nil {
		return StatResult{}, errcode.New("bad_payload", err.Error())
	}
	ch := r.registerCall(reqID)
	defer r.unregisterCall(reqID)

	if err := r.sendInner(ctx, proto.Frame{Type: proto.FrameTypeStatRequest, ReqID: reqID, Payload: reqJSON}); err != nil {
		return StatResult{}, networkError(err)
	}
	select {
	case <-ctx.Done():
		return StatResult{}, requestContextError(ctx)
	case f, ok := <-ch:
		if !ok {
			return StatResult{}, r.closedCallError()
		}
		switch f.Type {
		case proto.FrameTypeStatResponse:
			resp, err := fsproto.DecodeStatResponse(f.Payload)
			if err != nil {
				return StatResult{}, errcode.New("bad_payload", "stat: "+err.Error())
			}
			if resp.Err != "" {
				msg := "stat: " + resp.Err
				if resp.ErrDetail != "" {
					msg = msg + " (" + resp.ErrDetail + ")"
				}
				return StatResult{}, errcode.New(resp.Err, msg)
			}
			if resp.Entry == nil {
				return StatResult{}, errcode.New("protocol_error", "stat: missing entry")
			}
			return StatResult{Entry: *resp.Entry}, nil
		case proto.FrameTypeError:
			return StatResult{}, toolFrameError("stat", f)
		default:
			return StatResult{}, errcode.New("protocol_error", fmt.Sprintf("unexpected frame %d", f.Type))
		}
	}
}
