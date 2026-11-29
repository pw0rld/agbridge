package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/pw0rld/agbridge/internal/fileproto"
)

// UploadMaxBytes is the size cap for upload destinations. Much higher
// than the 10 MiB read/write limit since upload is explicitly the path
// for "move a real file across" rather than "AI generates a config".
const UploadMaxBytes = 1 << 30 // 1 GiB

// UploadHTTPTimeout is the per-request timeout when source="url".
const UploadHTTPTimeout = 5 * time.Minute

const (
	uploadDialTimeout   = 15 * time.Second
	uploadHeaderTimeout = 30 * time.Second
	maxUploadRedirects  = 10
)

// ErrSSRFBlocked indicates that a URL or resolved target IP violated the
// outbound SSRF network policy.
var ErrSSRFBlocked = errors.New("ssrf_blocked")

var (
	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	ipv4BroadcastIP = netip.MustParseAddr("255.255.255.255")
)

// UploadURLOptions customizes UploadURL network policy (used by unit tests
// targeting local httptest servers while keeping production fail-closed).
type UploadURLOptions struct {
	// AllowLoopback permits 127.0.0.0/8 and ::1 (link-local/metadata remain blocked).
	AllowLoopback bool
	// AllowPrivate permits RFC1918 and RFC4193 private network addresses.
	AllowPrivate bool
	// HTTPClient overrides the hardened HTTP client when non-nil.
	HTTPClient *http.Client
}

// UploadChunks writes a file via bridge-supplied FileChunk frames.
// Same atomic-temp+rename + sha256 semantics as WriteFile but caps at
// UploadMaxBytes and validates optional ExpectedSha256.
func UploadChunks(ctx context.Context, req fileproto.UploadRequest, nextChunk ChunkSource) (fileproto.FileComplete, error) {
	if req.DestPath == "" {
		return fileproto.FileComplete{Err: "bad_payload", ErrDetail: "dest_path is required"}, nil
	}
	if info, err := os.Lstat(req.DestPath); err == nil && info.IsDir() {
		return fileproto.FileComplete{Err: "is_a_directory", ErrDetail: "destination path is a directory"}, nil
	}

	tmp, tmpPath, err := openUploadTemp(req.DestPath)
	if err != nil {
		return fileproto.FileComplete{Err: "tmp_create_failed", ErrDetail: err.Error()}, nil
	}

	hasher := sha256.New()
	var total int64
	for {
		if ctx.Err() != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
			return fileproto.FileComplete{}, ctx.Err()
		}
		c, srcErr := nextChunk()
		if srcErr != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
			return chunkSourceFailure(total, srcErr), nil
		}
		if len(c.Data) > 0 {
			if total+int64(len(c.Data)) > UploadMaxBytes {
				_ = tmp.Close()
				_ = os.Remove(tmpPath)
				return fileproto.FileComplete{Size: total, Err: "exceeds_max_size",
					ErrDetail: fmt.Sprintf("upload cap is %d bytes", UploadMaxBytes)}, nil
			}
			if _, err := tmp.Write(c.Data); err != nil {
				_ = tmp.Close()
				_ = os.Remove(tmpPath)
				return fileproto.FileComplete{Size: total, Err: "write_failed", ErrDetail: err.Error()}, nil
			}
			hasher.Write(c.Data)
			total += int64(len(c.Data))
		}
		if c.Eof {
			break
		}
	}

	return finalizeUpload(ctx, tmp, req, total, hasher)
}

// UploadURL has the daemon fetch the URL over HTTP/HTTPS and stream the body
// to the destination, enforcing SSRF protections against loopback, link-local,
// multicast, unspecified, and private IP ranges across initial dials and redirects.
func UploadURL(ctx context.Context, req fileproto.UploadRequest) (fileproto.FileComplete, error) {
	return UploadURLWithOptions(ctx, req, UploadURLOptions{})
}

// UploadURLWithOptions executes UploadURL with explicit network policy options.
func UploadURLWithOptions(ctx context.Context, req fileproto.UploadRequest, opts UploadURLOptions) (fileproto.FileComplete, error) {
	if req.DestPath == "" {
		return fileproto.FileComplete{Err: "bad_payload", ErrDetail: "dest_path is required"}, nil
	}
	if info, err := os.Lstat(req.DestPath); err == nil && info.IsDir() {
		return fileproto.FileComplete{Err: "is_a_directory", ErrDetail: "destination path is a directory"}, nil
	}
	if req.URL == "" {
		return fileproto.FileComplete{Err: "bad_payload", ErrDetail: "url is required when source=url"}, nil
	}
	if err := validateUploadURLTarget(req.URL, opts); err != nil {
		code := "bad_payload"
		if errors.Is(err, ErrSSRFBlocked) {
			code = "url_forbidden"
		}
		return fileproto.FileComplete{Err: code, ErrDetail: err.Error()}, nil
	}

	httpCtx, cancel := context.WithTimeout(ctx, UploadHTTPTimeout)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(httpCtx, http.MethodGet, req.URL, nil)
	if err != nil {
		return fileproto.FileComplete{Err: "bad_payload", ErrDetail: "invalid url: " + err.Error()}, nil
	}
	httpReq.Header.Set("User-Agent", "agbridge-upload/0.2")

	client := opts.HTTPClient
	if client == nil {
		client = newHardenedUploadClient(opts)
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		if errors.Is(err, ErrSSRFBlocked) {
			return fileproto.FileComplete{Err: "url_forbidden", ErrDetail: err.Error()}, nil
		}
		return fileproto.FileComplete{Err: "fetch_failed", ErrDetail: err.Error()}, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fileproto.FileComplete{Err: "fetch_failed",
			ErrDetail: fmt.Sprintf("HTTP %d from upstream", resp.StatusCode)}, nil
	}

	tmp, tmpPath, err := openUploadTemp(req.DestPath)
	if err != nil {
		return fileproto.FileComplete{Err: "tmp_create_failed", ErrDetail: err.Error()}, nil
	}

	hasher := sha256.New()
	limit := int64(UploadMaxBytes) + 1
	limited := io.LimitReader(resp.Body, limit)
	mw := io.MultiWriter(tmp, hasher)
	n, err := io.Copy(mw, limited)
	if err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fileproto.FileComplete{Size: n, Err: "fetch_failed", ErrDetail: err.Error()}, nil
	}
	if n > UploadMaxBytes {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fileproto.FileComplete{Size: n, Err: "exceeds_max_size",
			ErrDetail: fmt.Sprintf("URL response > %d byte upload cap", UploadMaxBytes)}, nil
	}

	return finalizeUpload(httpCtx, tmp, req, n, hasher)
}

func validateUploadURLTarget(rawURL string, opts UploadURLOptions) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("%w: unsupported url scheme %q (only http and https are allowed)", ErrSSRFBlocked, u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("url host is required")
	}
	if !opts.AllowLoopback && strings.EqualFold(host, "localhost") {
		return fmt.Errorf("%w: loopback host %q is not allowed", ErrSSRFBlocked, host)
	}
	if addr, parseErr := parseNormalizedAddr(host); parseErr == nil {
		if err := checkUploadResolvedIP(addr, opts); err != nil {
			return err
		}
	}
	return nil
}

func parseNormalizedAddr(host string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, err
	}
	return addr.WithZone("").Unmap(), nil
}

func checkUploadResolvedIP(addr netip.Addr, opts UploadURLOptions) error {
	addr = addr.WithZone("").Unmap()
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid IP address", ErrSSRFBlocked)
	}
	if addr.IsUnspecified() || (addr.Is4() && addr.As4()[0] == 0) {
		return fmt.Errorf("%w: unspecified address %s is not allowed", ErrSSRFBlocked, addr)
	}
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return fmt.Errorf("%w: link-local address %s is not allowed", ErrSSRFBlocked, addr)
	}
	if addr.IsMulticast() || addr == ipv4BroadcastIP {
		return fmt.Errorf("%w: multicast/broadcast address %s is not allowed", ErrSSRFBlocked, addr)
	}
	if !opts.AllowLoopback && addr.IsLoopback() {
		return fmt.Errorf("%w: loopback address %s is not allowed", ErrSSRFBlocked, addr)
	}
	if !opts.AllowPrivate && (addr.IsPrivate() || cgnatPrefix.Contains(addr)) {
		return fmt.Errorf("%w: private network address %s is not allowed", ErrSSRFBlocked, addr)
	}
	return nil
}

func newHardenedUploadClient(opts UploadURLOptions) *http.Client {
	dialer := &net.Dialer{
		Timeout:   uploadDialTimeout,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("%w: malformed dial address %q: %v", ErrSSRFBlocked, address, err)
			}
			addr, err := parseNormalizedAddr(host)
			if err != nil {
				return fmt.Errorf("%w: non-IP dial address %q: %v", ErrSSRFBlocked, host, err)
			}
			return checkUploadResolvedIP(addr, opts)
		},
	}
	transport := &http.Transport{
		Proxy:                 nil, // do not allow ambient HTTP_PROXY to bypass SSRF dial checks
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: uploadHeaderTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   UploadHTTPTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxUploadRedirects {
				return fmt.Errorf("stopped after %d redirects", maxUploadRedirects)
			}
			return validateUploadURLTarget(req.URL.String(), opts)
		},
	}
}

func openUploadTemp(destPath string) (*os.File, string, error) {
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, "", err
	}
	tmp, err := os.CreateTemp(dir, ".agbridge-upload-*")
	if err != nil {
		return nil, "", err
	}
	return tmp, tmp.Name(), nil
}

func finalizeUpload(ctx context.Context, tmp *os.File, req fileproto.UploadRequest, total int64, hasher hashWriter) (fileproto.FileComplete, error) {
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	sum := hex.EncodeToString(hasher.Sum(nil))
	if req.ExpectedSha256 != "" && sum != req.ExpectedSha256 {
		return fileproto.FileComplete{
			Size: total, Err: "sha256_mismatch",
			ErrDetail: fmt.Sprintf("expected %s got %s", req.ExpectedSha256, sum),
		}, nil
	}
	if req.ExpectedSize > 0 && req.ExpectedSize != total {
		return fileproto.FileComplete{
			Size: total, Err: "size_mismatch",
			ErrDetail: fmt.Sprintf("expected %d got %d", req.ExpectedSize, total),
		}, nil
	}
	createMode := os.FileMode(req.CreateMode).Perm()
	if createMode == 0 {
		createMode = 0o600
	}
	mode, err := replacementMode(req.DestPath, req.Mode, createMode)
	if err != nil {
		return fileproto.FileComplete{Size: total, Err: "stat_failed", ErrDetail: err.Error()}, nil
	}
	if err := tmp.Chmod(mode); err != nil {
		return fileproto.FileComplete{Size: total, Err: "chmod_failed", ErrDetail: err.Error()}, nil
	}
	if err := tmp.Sync(); err != nil {
		return fileproto.FileComplete{Size: total, Err: "write_failed", ErrDetail: err.Error()}, nil
	}
	if err := tmp.Close(); err != nil {
		return fileproto.FileComplete{Size: total, Err: "close_failed", ErrDetail: err.Error()}, nil
	}
	if err := ctx.Err(); err != nil {
		return fileproto.FileComplete{}, err
	}
	if err := os.Rename(tmpPath, req.DestPath); err != nil {
		if info, stErr := os.Lstat(req.DestPath); stErr == nil && info.IsDir() {
			return fileproto.FileComplete{Size: total, Err: "is_a_directory", ErrDetail: "destination path is a directory"}, nil
		}
		return fileproto.FileComplete{Size: total, Err: "rename_failed", ErrDetail: err.Error()}, nil
	}
	committed = true
	return fileproto.FileComplete{Size: total, Sha256: sum}, nil
}

// hashWriter narrows hash.Hash to what finalizeUpload needs (lets us
// avoid importing crypto/hash in the signature).
type hashWriter interface {
	io.Writer
	Sum(b []byte) []byte
}
