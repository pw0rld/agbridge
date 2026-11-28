package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/pw0rld/agbridge/internal/fileproto"
)

// ChunkSource yields successive FileChunk frames. WriteFile loops until it
// receives a chunk with Eof=true (or an error).
type ChunkSource func() (fileproto.FileChunk, error)

// WriteFile receives chunks via nextChunk and writes them to a temp file in
// the same directory as req.Path, then renames into place. maxBytes caps
// total bytes received.
//
// Returns FileComplete with Err set on user-visible failures
// (not_found, is_a_directory, exceeds_max_size, write_failed, source_error).
// The target file is never partially overwritten — failures leave the original
// (if any) in place.
func WriteFile(ctx context.Context, req fileproto.FileWriteRequest, maxBytes int64, nextChunk ChunkSource) (fileproto.FileComplete, error) {
	if req.Path == "" {
		return fileproto.FileComplete{Err: "bad_payload", ErrDetail: "path is required"}, nil
	}
	if info, err := os.Lstat(req.Path); err == nil && info.IsDir() {
		return fileproto.FileComplete{Err: "is_a_directory", ErrDetail: "target path is a directory"}, nil
	}

	dir := filepath.Dir(req.Path)
	dirInfo, err := os.Stat(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fileproto.FileComplete{Err: "not_found", ErrDetail: "parent directory does not exist: " + dir}, nil
		}
		return fileproto.FileComplete{Err: "tmp_create_failed", ErrDetail: err.Error()}, nil
	}
	if !dirInfo.IsDir() {
		return fileproto.FileComplete{Err: "not_a_directory", ErrDetail: "parent path is not a directory: " + dir}, nil
	}

	tmp, err := os.CreateTemp(dir, ".agbridge-write-*")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fileproto.FileComplete{Err: "not_found", ErrDetail: err.Error()}, nil
		}
		return fileproto.FileComplete{Err: "tmp_create_failed", ErrDetail: err.Error()}, nil
	}
	tmpPath := tmp.Name()
	cleanupTmp := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}

	hasher := sha256.New()
	var total int64
	for {
		if ctx.Err() != nil {
			cleanupTmp()
			return fileproto.FileComplete{}, ctx.Err()
		}
		c, err := nextChunk()
		if err != nil {
			cleanupTmp()
			return chunkSourceFailure(total, err), nil
		}
		if len(c.Data) > 0 {
			if total+int64(len(c.Data)) > maxBytes {
				cleanupTmp()
				return fileproto.FileComplete{Size: total, Err: "exceeds_max_size"}, nil
			}
			if _, werr := tmp.Write(c.Data); werr != nil {
				cleanupTmp()
				return fileproto.FileComplete{Size: total, Err: "write_failed"}, nil
			}
			hasher.Write(c.Data)
			total += int64(len(c.Data))
		}
		if c.Eof {
			break
		}
	}

	mode, err := replacementMode(req.Path, req.Mode, 0o600)
	if err != nil {
		cleanupTmp()
		return fileproto.FileComplete{Size: total, Err: "stat_failed", ErrDetail: err.Error()}, nil
	}
	if err := tmp.Chmod(mode); err != nil {
		cleanupTmp()
		return fileproto.FileComplete{Size: total, Err: "chmod_failed", ErrDetail: err.Error()}, nil
	}
	if err := tmp.Sync(); err != nil {
		cleanupTmp()
		return fileproto.FileComplete{Size: total, Err: "write_failed", ErrDetail: err.Error()}, nil
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fileproto.FileComplete{Size: total, Err: "close_failed", ErrDetail: err.Error()}, nil
	}
	if err := ctx.Err(); err != nil {
		_ = os.Remove(tmpPath)
		return fileproto.FileComplete{}, err
	}
	if err := os.Rename(tmpPath, req.Path); err != nil {
		_ = os.Remove(tmpPath)
		if info, stErr := os.Lstat(req.Path); stErr == nil && info.IsDir() {
			return fileproto.FileComplete{Size: total, Err: "is_a_directory", ErrDetail: "target path is a directory"}, nil
		}
		return fileproto.FileComplete{Size: total, Err: "rename_failed", ErrDetail: err.Error()}, nil
	}
	return fileproto.FileComplete{Size: total, Sha256: hex.EncodeToString(hasher.Sum(nil))}, nil
}

func chunkSourceFailure(total int64, err error) fileproto.FileComplete {
	code := "source_error"
	if errors.Is(err, context.DeadlineExceeded) {
		code = "timeout"
	}
	return fileproto.FileComplete{Size: total, Err: code, ErrDetail: err.Error()}
}

// replacementMode preserves ordinary permission bits when replacing a regular
// file and no explicit mode was requested. The final path component is replaced
// by rename, so use Lstat to avoid inheriting the mode of a symlink target.
func replacementMode(path string, mode uint32, createMode os.FileMode) (os.FileMode, error) {
	if mode != 0 {
		return os.FileMode(mode), nil
	}
	info, err := os.Lstat(path)
	switch {
	case err == nil && info.Mode().IsRegular():
		return info.Mode().Perm(), nil
	case err != nil && !os.IsNotExist(err):
		return 0, err
	default:
		return createMode, nil
	}
}
