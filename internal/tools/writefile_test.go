package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/pw0rld/agbridge/internal/fileproto"
)

func chunksFrom(data []byte, chunkSize int) func() (fileproto.FileChunk, error) {
	pos := 0
	return func() (fileproto.FileChunk, error) {
		if pos >= len(data) {
			return fileproto.FileChunk{Eof: true}, nil
		}
		end := pos + chunkSize
		if end > len(data) {
			end = len(data)
		}
		c := fileproto.FileChunk{Data: append([]byte(nil), data[pos:end]...)}
		pos = end
		if pos >= len(data) {
			c.Eof = true
		}
		return c, nil
	}
}

func TestWriteFileHappy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.txt")
	body := []byte("hello write\n")
	complete, err := WriteFile(context.Background(),
		fileproto.FileWriteRequest{Path: path, Mode: 0o600}, 1<<20,
		chunksFrom(body, 1024))
	if err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if complete.Err != "" {
		t.Fatalf("complete.Err: %q", complete.Err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(body) {
		t.Errorf("file: %q, want %q", got, body)
	}
	if complete.Size != int64(len(body)) {
		t.Errorf("size: %d", complete.Size)
	}
	sum := sha256.Sum256(body)
	if complete.Sha256 != hex.EncodeToString(sum[:]) {
		t.Errorf("sha256 mismatch")
	}
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(path)
		if info.Mode().Perm() != 0o600 {
			t.Errorf("mode: %v", info.Mode())
		}
	}
}

func TestWriteFileChunked(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "big.bin")
	body := make([]byte, 200*1024)
	for i := range body {
		body[i] = byte(i)
	}
	_, err := WriteFile(context.Background(),
		fileproto.FileWriteRequest{Path: path}, 1<<20,
		chunksFrom(body, 32*1024))
	if err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	got, _ := os.ReadFile(path)
	if string(got) != string(body) {
		t.Errorf("content mismatch")
	}
}

func TestWriteFileNoPathGate(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "out.txt") // no allowlist anywhere
	data := []byte("hello")
	src := func() func() (fileproto.FileChunk, error) {
		sent := false
		return func() (fileproto.FileChunk, error) {
			if sent {
				return fileproto.FileChunk{Eof: true}, nil
			}
			sent = true
			return fileproto.FileChunk{Data: data, Eof: true}, nil
		}
	}()
	got, err := WriteFile(context.Background(), fileproto.FileWriteRequest{Path: dest}, int64(len(data)), src)
	if err != nil {
		t.Fatalf("WriteFile err: %v", err)
	}
	if got.Err != "" {
		t.Fatalf("unexpected tool err: %q / %q", got.Err, got.ErrDetail)
	}
	if b, _ := os.ReadFile(dest); string(b) != "hello" {
		t.Fatalf("file contents = %q, want hello", string(b))
	}
}

func TestWriteFileExceedsMaxSize(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "huge")
	complete, err := WriteFile(context.Background(),
		fileproto.FileWriteRequest{Path: path}, 100,
		chunksFrom(make([]byte, 1024), 64))
	if err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if complete.Err != "exceeds_max_size" {
		t.Errorf("err: %q", complete.Err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("target file should not exist")
	}
}

func TestWriteFileAtomicOnSourceError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "victim")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	failing := func() (fileproto.FileChunk, error) {
		return fileproto.FileChunk{}, io.ErrUnexpectedEOF
	}
	complete, err := WriteFile(context.Background(),
		fileproto.FileWriteRequest{Path: path}, 1<<20, failing)
	if err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if complete.Err == "" {
		t.Error("expected complete.Err on chunk source failure")
	}
	got, _ := os.ReadFile(path)
	if string(got) != "old" {
		t.Errorf("target was overwritten: %q", got)
	}
}

func TestWriteAndUploadDestinationMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX file permissions")
	}
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		put  func(string, uint32) (fileproto.FileComplete, error)
		mode os.FileMode
	}{
		{"write", func(path string, mode uint32) (fileproto.FileComplete, error) {
			return WriteFile(ctx, fileproto.FileWriteRequest{Path: path, Mode: mode}, 1024, chunksFrom([]byte("new"), 3))
		}, 0o600},
		{"put", func(path string, mode uint32) (fileproto.FileComplete, error) {
			req := fileproto.UploadRequest{DestPath: path, Mode: mode, CreateMode: 0o644, Source: "chunks"}
			return UploadChunks(ctx, req, chunksFrom([]byte("new"), 3))
		}, 0o644},
		{"legacy upload", func(path string, mode uint32) (fileproto.FileComplete, error) {
			req := fileproto.UploadRequest{DestPath: path, Mode: mode, Source: "chunks"}
			return UploadChunks(ctx, req, chunksFrom([]byte("new"), 3))
		}, 0o600},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "target")
			readMode := func() os.FileMode {
				t.Helper()
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				return info.Mode().Perm()
			}
			write := func(mode uint32) {
				t.Helper()
				result, err := tc.put(path, mode)
				if err != nil || result.Err != "" {
					t.Fatalf("write: %+v, %v", result, err)
				}
			}

			write(0)
			if got := readMode(); got != tc.mode {
				t.Errorf("new file mode = %o, want %o", got, tc.mode)
			}
			for _, mode := range []os.FileMode{0o600, 0o755} {
				if err := os.Chmod(path, mode); err != nil {
					t.Fatal(err)
				}
				write(0)
				if got := readMode(); got != mode {
					t.Errorf("replacement mode = %o, want %o", got, mode)
				}
			}
			write(0o640)
			if got := readMode(); got != 0o640 {
				t.Errorf("explicit replacement mode = %o, want 640", got)
			}
		})
	}
}

func TestWriteFileParentDirNotFound(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "missing-parent", "out.txt")
	complete, err := WriteFile(context.Background(),
		fileproto.FileWriteRequest{Path: dest}, 1<<20,
		chunksFrom([]byte("hello"), 5))
	if err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if complete.Err != "not_found" {
		t.Errorf("expected not_found when parent dir is missing, got %q (%s)", complete.Err, complete.ErrDetail)
	}
}

func TestWriteFileRejectsDirectory(t *testing.T) {
	dir := t.TempDir()
	complete, err := WriteFile(context.Background(),
		fileproto.FileWriteRequest{Path: dir}, 1<<20,
		chunksFrom([]byte("hello"), 5))
	if err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if complete.Err != "is_a_directory" {
		t.Errorf("expected is_a_directory, got %q (%s)", complete.Err, complete.ErrDetail)
	}
}
