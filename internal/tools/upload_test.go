package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pw0rld/agbridge/internal/fileproto"
)

func chunksFromBytes(data []byte, chunk int) func() (fileproto.FileChunk, error) {
	pos := 0
	return func() (fileproto.FileChunk, error) {
		if pos >= len(data) {
			return fileproto.FileChunk{Eof: true}, nil
		}
		end := pos + chunk
		if end > len(data) {
			end = len(data)
		}
		c := fileproto.FileChunk{
			Data: append([]byte(nil), data[pos:end]...),
			Eof:  end == len(data),
		}
		pos = end
		return c, nil
	}
}

func TestUploadChunksHappy(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "out.bin")
	body := []byte("hello upload chunks\n")

	complete, err := UploadChunks(context.Background(),
		fileproto.UploadRequest{DestPath: dst, Mode: 0o644, Source: "chunks"},
		chunksFromBytes(body, 5))
	if err != nil {
		t.Fatalf("UploadChunks: %v", err)
	}
	if complete.Err != "" {
		t.Fatalf("err: %q %s", complete.Err, complete.ErrDetail)
	}
	got, _ := os.ReadFile(dst)
	if string(got) != string(body) {
		t.Errorf("content mismatch: %q", got)
	}
	if complete.Size != int64(len(body)) {
		t.Errorf("size: %d want %d", complete.Size, len(body))
	}
	want := sha256.Sum256(body)
	if complete.Sha256 != hex.EncodeToString(want[:]) {
		t.Errorf("sha256 mismatch")
	}
}

func TestUploadChunksNoPathGate(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "out.bin")
	complete, _ := UploadChunks(context.Background(),
		fileproto.UploadRequest{DestPath: dst, Source: "chunks"},
		chunksFromBytes([]byte("x"), 1))
	if complete.Err != "" {
		t.Errorf("unexpected err: %q (%s)", complete.Err, complete.ErrDetail)
	}
}

func TestUploadChunksShaMismatch(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "out.bin")
	complete, _ := UploadChunks(context.Background(),
		fileproto.UploadRequest{
			DestPath: dst, Source: "chunks",
			ExpectedSha256: "deadbeef" + strings.Repeat("0", 56),
		},
		chunksFromBytes([]byte("hello"), 5))
	if complete.Err != "sha256_mismatch" {
		t.Errorf("err: %q (%s)", complete.Err, complete.ErrDetail)
	}
	if _, err := os.Stat(dst); err == nil {
		t.Errorf("dest file should be absent on sha256_mismatch")
	}
}

func TestUploadChunksSizeMismatch(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "out.bin")
	complete, _ := UploadChunks(context.Background(),
		fileproto.UploadRequest{DestPath: dst, Source: "chunks", ExpectedSize: 999},
		chunksFromBytes([]byte("hi"), 2))
	if complete.Err != "size_mismatch" {
		t.Errorf("err: %q (%s)", complete.Err, complete.ErrDetail)
	}
	if _, err := os.Stat(dst); err == nil {
		t.Errorf("dest file should be absent on size_mismatch")
	}
}

func TestUploadChunksAtomicWhenCancelled(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "out.bin")
	_ = os.WriteFile(dst, []byte("ORIGINAL"), 0o644)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	complete, err := UploadChunks(ctx,
		fileproto.UploadRequest{DestPath: dst, Source: "chunks"},
		chunksFromBytes([]byte("new"), 1))
	if err == nil && complete.Err == "" {
		t.Errorf("expected error on cancelled ctx")
	}
	got, _ := os.ReadFile(dst)
	if string(got) != "ORIGINAL" {
		t.Errorf("original file disturbed: %q", got)
	}
}

func TestUploadRejectsDirectoryDestination(t *testing.T) {
	dir := t.TempDir()
	c1, err := UploadChunks(context.Background(),
		fileproto.UploadRequest{DestPath: dir, Source: "chunks"},
		chunksFromBytes([]byte("hi"), 2))
	if err != nil {
		t.Fatalf("UploadChunks: %v", err)
	}
	if c1.Err != "is_a_directory" {
		t.Errorf("UploadChunks expected is_a_directory, got %q (%s)", c1.Err, c1.ErrDetail)
	}

	c2, err := UploadURL(context.Background(),
		fileproto.UploadRequest{DestPath: dir, Source: "url", URL: "https://example.com/file.bin"})
	if err != nil {
		t.Fatalf("UploadURL: %v", err)
	}
	if c2.Err != "is_a_directory" {
		t.Errorf("UploadURL expected is_a_directory, got %q (%s)", c2.Err, c2.ErrDetail)
	}
}

func TestUploadURLHappy(t *testing.T) {
	body := []byte("hello from http server\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	dir := t.TempDir()
	dst := filepath.Join(dir, "out.bin")
	complete, err := UploadURLWithOptions(context.Background(),
		fileproto.UploadRequest{DestPath: dst, Source: "url", URL: srv.URL, Mode: 0o600},
		UploadURLOptions{AllowLoopback: true})
	if err != nil {
		t.Fatalf("UploadURLWithOptions: %v", err)
	}
	if complete.Err != "" {
		t.Fatalf("err: %q (%s)", complete.Err, complete.ErrDetail)
	}
	got, _ := os.ReadFile(dst)
	if string(got) != string(body) {
		t.Errorf("content mismatch: %q want %q", got, body)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(dst)
		if st.Mode().Perm() != 0o600 {
			t.Errorf("mode: %o", st.Mode().Perm())
		}
	}
}

func TestUploadURL404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()
	dir := t.TempDir()
	dst := filepath.Join(dir, "out.bin")
	complete, _ := UploadURLWithOptions(context.Background(),
		fileproto.UploadRequest{DestPath: dst, Source: "url", URL: srv.URL},
		UploadURLOptions{AllowLoopback: true})
	if complete.Err != "fetch_failed" {
		t.Errorf("err: %q (%s)", complete.Err, complete.ErrDetail)
	}
	if !strings.Contains(complete.ErrDetail, "404") {
		t.Errorf("ErrDetail should include status: %q", complete.ErrDetail)
	}
}

func TestUploadURLShaMismatchAborts(t *testing.T) {
	body := []byte("hello\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	dir := t.TempDir()
	dst := filepath.Join(dir, "out.bin")
	complete, _ := UploadURLWithOptions(context.Background(),
		fileproto.UploadRequest{
			DestPath: dst, Source: "url", URL: srv.URL,
			ExpectedSha256: "0000000000000000000000000000000000000000000000000000000000000000",
		},
		UploadURLOptions{AllowLoopback: true})
	if complete.Err != "sha256_mismatch" {
		t.Errorf("err: %q (%s)", complete.Err, complete.ErrDetail)
	}
	if _, err := os.Stat(dst); err == nil {
		t.Errorf("dest must not exist on mismatch")
	}
}

func TestUploadURLBlocksSSRFByDefault(t *testing.T) {
	var hits atomic.Int32
	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("secret-internal-response"))
	}))
	defer localSrv.Close()

	blockedURLs := []string{
		localSrv.URL,
		"http://localhost:8080/internal",
		"http://[::1]:8080/internal",
		"http://[::ffff:127.0.0.1]:8080/internal",
		"http://169.254.169.254/latest/meta-data/",
		"http://[fe80::1]/meta",
		"http://10.0.0.1/admin",
		"http://172.16.5.4/admin",
		"http://192.168.1.1/admin",
		"http://[fd00::1234]/admin",
		"http://100.64.0.1/meta",
		"http://0.0.0.0:80/",
		"http://[::]:80/",
		"http://224.0.0.1/",
		"file:///etc/passwd",
		"ftp://example.com/pub/file",
		"gopher://127.0.0.1:70/",
	}

	dir := t.TempDir()
	for i, targetURL := range blockedURLs {
		dst := filepath.Join(dir, "blocked", string(rune('a'+i)))
		complete, err := UploadURL(context.Background(), fileproto.UploadRequest{
			DestPath: dst,
			Source:   "url",
			URL:      targetURL,
		})
		if err != nil {
			t.Fatalf("url=%s unexpected Go err: %v", targetURL, err)
		}
		if complete.Err != "url_forbidden" {
			t.Errorf("url=%s expected Err=url_forbidden, got %q (%s)", targetURL, complete.Err, complete.ErrDetail)
		}
		if _, stErr := os.Stat(dst); stErr == nil {
			t.Errorf("url=%s must not create destination file", targetURL)
		}
	}
	if got := hits.Load(); got != 0 {
		t.Errorf("local httptest server received %d requests despite SSRF block!", got)
	}
}

func TestUploadURLBlocksRedirectToMetadataOrBadScheme(t *testing.T) {
	for _, redirectTarget := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1/secret",
		"file:///etc/passwd",
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, redirectTarget, http.StatusFound)
		}))
		dir := t.TempDir()
		dst := filepath.Join(dir, "redirect.bin")
		complete, err := UploadURLWithOptions(context.Background(),
			fileproto.UploadRequest{DestPath: dst, Source: "url", URL: srv.URL},
			UploadURLOptions{AllowLoopback: true})
		srv.Close()
		if err != nil {
			t.Fatalf("redirect->%s err: %v", redirectTarget, err)
		}
		if complete.Err != "url_forbidden" {
			t.Errorf("redirect->%s expected url_forbidden, got %q (%s)",
				redirectTarget, complete.Err, complete.ErrDetail)
		}
	}
}
