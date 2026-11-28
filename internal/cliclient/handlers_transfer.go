package cliclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/pw0rld/agbridge/internal/errcode"
	"github.com/pw0rld/agbridge/internal/fileproto"
	"github.com/pw0rld/agbridge/internal/proto"
)

// UploadRequest describes a file upload to the daemon.
type UploadRequest struct {
	DestPath       string
	Source         string // "chunks" | "url" | "local_path"
	Chunks         [][]byte
	URL            string
	LocalPath      string
	Mode           uint32
	CreateMode     uint32
	ExpectedSize   int64
	ExpectedSha256 string
}

// DownloadRequest describes a file download from the daemon.
type DownloadRequest struct {
	SrcPath  string
	DestPath string
	Offset   int64
	Limit    int64
}

// TransferResult reports the verified size, SHA-256, paths, and optional
// inline bytes (when DownloadRequest.DestPath is empty).
type TransferResult struct {
	Size     int64
	Sha256   string
	SrcPath  string
	DestPath string
	Data     []byte
}

// Upload transfers a file to the daemon. Source modes:
//   - "chunks": inline byte chunks
//   - "url": daemon fetches from URL
//   - "local_path": bridge reads from its own disk and streams 1 MiB chunks
func (r *Router) Upload(ctx context.Context, req UploadRequest) (TransferResult, error) {
	if req.DestPath == "" {
		return TransferResult{}, errcode.New("bad_payload", "dest_path required")
	}
	var totalBytes *float64
	switch req.Source {
	case "chunks":
		if len(req.Chunks) == 0 {
			return TransferResult{}, errcode.New("bad_payload", "chunks must be non-empty for source=chunks")
		}
		var sum int64
		for _, c := range req.Chunks {
			sum += int64(len(c))
		}
		total := float64(sum)
		totalBytes = &total
	case "url":
		if req.URL == "" {
			return TransferResult{}, errcode.New("bad_payload", "url required for source=url")
		}
	case "local_path":
		if req.LocalPath == "" {
			return TransferResult{}, errcode.New("bad_payload", "local_path required for source=local_path")
		}
		info, err := os.Stat(req.LocalPath)
		if err != nil {
			return TransferResult{}, errcode.New("bad_payload", "local_path: "+err.Error())
		}
		if info.IsDir() {
			return TransferResult{}, errcode.New("is_a_directory", fmt.Sprintf("local_path %q is a directory", req.LocalPath))
		}
		total := float64(info.Size())
		totalBytes = &total
	default:
		return TransferResult{}, errcode.New("bad_payload", "source must be 'chunks', 'url', or 'local_path'")
	}

	emit := EmitterFromContext(ctx)
	reqID := newReqID()
	daemonSource := req.Source
	if daemonSource == "local_path" {
		daemonSource = "chunks"
	}
	reqJSON, err := fileproto.UploadRequest{
		DestPath:       req.DestPath,
		Mode:           req.Mode,
		CreateMode:     req.CreateMode,
		Source:         daemonSource,
		URL:            req.URL,
		ExpectedSize:   req.ExpectedSize,
		ExpectedSha256: req.ExpectedSha256,
	}.Encode()
	if err != nil {
		return TransferResult{}, errcode.New("bad_payload", err.Error())
	}

	ch := r.registerCall(reqID)
	defer r.unregisterCall(reqID)
	if err := r.sendInner(ctx, proto.Frame{Type: proto.FrameTypeUploadRequest, ReqID: reqID, Payload: reqJSON}); err != nil {
		return TransferResult{}, networkError(err)
	}

	var bytesSent int64
	if req.Source == "chunks" {
		for i, data := range req.Chunks {
			eof := i == len(req.Chunks)-1
			if err := r.sendFileChunk(ctx, reqID, fileproto.FileChunk{Data: data, Eof: eof}); err != nil {
				return TransferResult{}, networkError(err)
			}
			bytesSent += int64(len(data))
			emit(float64(bytesSent), totalBytes, "")
		}
	}

	if req.Source == "local_path" {
		f, err := os.Open(req.LocalPath)
		if err != nil {
			return TransferResult{}, errcode.New("bad_payload", "open local_path: "+err.Error())
		}
		defer f.Close()
		const chunkSize = 1 << 20
		buf := make([]byte, chunkSize)
		for {
			n, rerr := f.Read(buf)
			if n > 0 {
				data := make([]byte, n)
				copy(data, buf[:n])
				eof := rerr == io.EOF
				if err := r.sendFileChunk(ctx, reqID, fileproto.FileChunk{Data: data, Eof: eof}); err != nil {
					return TransferResult{}, networkError(err)
				}
				bytesSent += int64(n)
				emit(float64(bytesSent), totalBytes, "")
				if eof {
					break
				}
			}
			if rerr == io.EOF {
				if err := r.sendFileChunk(ctx, reqID, fileproto.FileChunk{Eof: true}); err != nil {
					return TransferResult{}, networkError(err)
				}
				if bytesSent == 0 {
					emit(0, totalBytes, "")
				}
				break
			}
			if rerr != nil {
				return TransferResult{}, errcode.New("bad_payload", "local_path read: "+rerr.Error())
			}
		}
	}

	select {
	case <-ctx.Done():
		return TransferResult{}, requestContextError(ctx)
	case f, ok := <-ch:
		if !ok {
			return TransferResult{}, r.closedCallError()
		}
		switch f.Type {
		case proto.FrameTypeFileComplete:
			c, err := fileproto.DecodeFileComplete(f.Payload)
			if err != nil {
				return TransferResult{}, errcode.New("bad_payload", "upload: "+err.Error())
			}
			if c.Err != "" {
				msg := "upload: " + c.Err
				if c.ErrDetail != "" {
					msg = msg + " (" + c.ErrDetail + ")"
				}
				return TransferResult{}, errcode.New(c.Err, msg)
			}
			return TransferResult{
				Size:     c.Size,
				Sha256:   c.Sha256,
				DestPath: req.DestPath,
			}, nil
		case proto.FrameTypeError:
			return TransferResult{}, toolFrameError("upload", f)
		default:
			return TransferResult{}, errcode.New("protocol_error", fmt.Sprintf("unexpected frame %d", f.Type))
		}
	}
}

// Download streams a file from the daemon. With DestPath set, chunks stream
// to a temporary file and commit atomically after size + SHA-256 verification.
// Without DestPath, content is buffered in memory (up to 10 MiB).
func (r *Router) Download(ctx context.Context, req DownloadRequest) (TransferResult, error) {
	if req.SrcPath == "" {
		return TransferResult{}, errcode.New("bad_payload", "src_path required")
	}
	if req.DestPath != "" {
		if info, err := os.Stat(req.DestPath); err == nil && info.IsDir() {
			return TransferResult{}, errcode.New("is_a_directory", fmt.Sprintf("destination %q is a directory", req.DestPath))
		}
	}

	reqID := newReqID()
	reqJSON, err := fileproto.DownloadRequest{
		SrcPath: req.SrcPath,
		Offset:  req.Offset,
		Limit:   req.Limit,
	}.Encode()
	if err != nil {
		return TransferResult{}, errcode.New("bad_payload", err.Error())
	}

	ch := r.registerCall(reqID)
	defer r.unregisterCall(reqID)
	if err := r.sendInner(ctx, proto.Frame{Type: proto.FrameTypeDownloadRequest, ReqID: reqID, Payload: reqJSON}); err != nil {
		return TransferResult{}, networkError(err)
	}

	emit := EmitterFromContext(ctx)
	var bytesReceived int64

	var (
		tmp     *os.File
		tmpPath string
		content []byte
	)
	hasher := sha256.New()
	if req.DestPath != "" {
		tmp, err = os.CreateTemp(filepath.Dir(req.DestPath), ".agbridge-get-*")
		if err != nil {
			return TransferResult{}, errcode.New("write_failed", err.Error())
		}
		tmpPath = tmp.Name()
		defer func() {
			if tmpPath != "" {
				_ = tmp.Close()
				_ = os.Remove(tmpPath)
			}
		}()
	}

	for {
		select {
		case <-ctx.Done():
			return TransferResult{}, requestContextError(ctx)
		case fr, ok := <-ch:
			if !ok {
				return TransferResult{}, r.closedCallError()
			}
			switch fr.Type {
			case proto.FrameTypeFileChunk:
				c, err := fileproto.DecodeFileChunk(fr.Payload)
				if err != nil {
					return TransferResult{}, errcode.New("bad_payload", err.Error())
				}
				if tmp != nil {
					if _, err := tmp.Write(c.Data); err != nil {
						return TransferResult{}, errcode.New("write_failed", err.Error())
					}
					_, _ = hasher.Write(c.Data)
				} else {
					if int64(len(content))+int64(len(c.Data)) > maxBufferedOutput {
						return TransferResult{}, errcode.New("exceeds_max_size",
							"download without dest_path exceeds 10 MB cap; pass dest_path to stream to disk")
					}
					content = append(content, c.Data...)
				}
				if len(c.Data) > 0 {
					bytesReceived += int64(len(c.Data))
					emit(float64(bytesReceived), nil, "")
				}
			case proto.FrameTypeFileComplete:
				c, err := fileproto.DecodeFileComplete(fr.Payload)
				if err != nil {
					return TransferResult{}, errcode.New("bad_payload", "download: "+err.Error())
				}
				if c.Err != "" {
					msg := "download: " + c.Err
					if c.ErrDetail != "" {
						msg = msg + " (" + c.ErrDetail + ")"
					}
					return TransferResult{}, errcode.New(c.Err, msg)
				}
				if bytesReceived == 0 && c.Size == 0 {
					zero := float64(0)
					emit(0, &zero, "")
				}
				if tmp != nil {
					if c.Size != bytesReceived {
						msg := fmt.Sprintf("download: expected %d bytes, received %d", c.Size, bytesReceived)
						return TransferResult{}, errcode.New("size_mismatch", msg)
					}
					if hex.EncodeToString(hasher.Sum(nil)) != c.Sha256 {
						return TransferResult{}, errcode.New("sha256_mismatch", "download: checksum verification failed")
					}
					if err := commitDownload(ctx, tmp, req.DestPath); err != nil {
						var typed errcode.Error
						if errors.As(err, &typed) {
							return TransferResult{}, typed
						}
						return TransferResult{}, errcode.New("write_failed", err.Error())
					}
					tmpPath = ""
					return TransferResult{
						Size:     c.Size,
						Sha256:   c.Sha256,
						SrcPath:  req.SrcPath,
						DestPath: req.DestPath,
					}, nil
				}
				if content == nil {
					content = []byte{}
				}
				return TransferResult{
					Size:    c.Size,
					Sha256:  c.Sha256,
					SrcPath: req.SrcPath,
					Data:    content,
				}, nil
			case proto.FrameTypeError:
				return TransferResult{}, toolFrameError("download", fr)
			default:
				return TransferResult{}, errcode.New("protocol_error", fmt.Sprintf("unexpected frame %d", fr.Type))
			}
		}
	}
}

func commitDownload(ctx context.Context, tmp *os.File, destPath string) error {
	info, err := os.Lstat(destPath)
	switch {
	case err == nil && info.IsDir():
		return errcode.New("is_a_directory", fmt.Sprintf("destination %q is a directory", destPath))
	case err == nil && info.Mode().IsRegular():
		if err := tmp.Chmod(info.Mode().Perm()); err != nil {
			return err
		}
	case err != nil && !os.IsNotExist(err):
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), destPath)
}
