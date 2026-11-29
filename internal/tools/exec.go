// Package tools holds the daemon-side implementations of MCP tools.
package tools

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pw0rld/agbridge/internal/execproto"
)

// MaxBytesPerStream caps each subprocess output stream per request.
const MaxBytesPerStream = 1 << 20 // 1 MB

// ErrExecDisabled is returned when the daemon's exec capability is off.
var ErrExecDisabled = errors.New("tools: exec disabled on this daemon")

// OnChunk is called for each non-empty stdout/stderr chunk during exec.
type OnChunk func(execproto.ExecChunk)

// osEnviron is a seam for tests; defaults to os.Environ.
var osEnviron = os.Environ

// Exec runs req and streams chunks via onChunk.
func Exec(ctx context.Context, req execproto.ExecRequest, execEnabled bool, envAllowlist []string, onChunk OnChunk) (execproto.ExecComplete, error) {
	return ExecContext(ctx, req, execEnabled, envAllowlist, onChunk)
}

// ExecContext runs req and streams chunks via onChunk. execEnabled is the
// daemon's exec capability switch: when false, exec is refused outright.
// envAllowlist lists environment variable names allowed into the subprocess;
// keys in req.Env outside envAllowlist are rejected and reported sorted in
// ExecComplete.DroppedEnv.
func ExecContext(ctx context.Context, req execproto.ExecRequest, execEnabled bool, envAllowlist []string, onChunk OnChunk) (execproto.ExecComplete, error) {
	if !execEnabled {
		return execproto.ExecComplete{}, ErrExecDisabled
	}
	cctx, cancel := context.WithTimeout(ctx, req.Timeout())
	defer cancel()

	env, dropped := buildEnv(envAllowlist, req.Env)
	cmd := exec.CommandContext(cctx, req.Cmd, req.Args...)
	cmd.Dir = req.Cwd
	cmd.Env = env
	configureProcGroup(cmd)
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return killProcGroup(cmd.Process, "KILL")
	}
	// Force-close pipes if grandchildren survive Cancel so Wait returns promptly.
	cmd.WaitDelay = 500 * time.Millisecond

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return execproto.ExecComplete{}, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return execproto.ExecComplete{}, err
	}
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return execproto.ExecComplete{}, err
	}

	var wg sync.WaitGroup
	var stdoutTruncated, stderrTruncated bool
	wg.Add(2)
	go func() {
		defer wg.Done()
		stdoutTruncated = streamChunks(stdout, "stdout", onChunk)
	}()
	go func() {
		defer wg.Done()
		stderrTruncated = streamChunks(stderr, "stderr", onChunk)
	}()

	// Drain pipes before cmd.Wait — Wait closes parent pipe ends, so calling
	// it before goroutines reach EOF can truncate fast-exiting commands.
	wg.Wait()
	waitErr := cmd.Wait()
	dur := time.Since(start)

	complete := execproto.ExecComplete{
		DurationMs: int(dur / time.Millisecond),
		TimedOut:   cctx.Err() == context.DeadlineExceeded,
		Truncated:  stdoutTruncated || stderrTruncated,
		DroppedEnv: dropped,
	}
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			complete.ExitCode = ee.ExitCode()
		} else {
			complete.ExitCode = -1
		}
	} else {
		complete.ExitCode = 0
	}
	return complete, nil
}

func envKeyNorm(k string) string {
	if runtime.GOOS == "windows" {
		return strings.ToUpper(k)
	}
	return k
}

func buildEnv(allow []string, extra map[string]string) ([]string, []string) {
	allowed := make(map[string]struct{}, len(allow))
	for _, k := range allow {
		allowed[envKeyNorm(k)] = struct{}{}
	}

	merged := make(map[string]string, len(allow))
	seenNorm := make(map[string]string, len(allow))
	order := make([]string, 0, len(allow))
	for _, kv := range osEnviron() {
		if eq := strings.IndexByte(kv, '='); eq >= 0 {
			k := kv[:eq]
			nk := envKeyNorm(k)
			if _, ok := allowed[nk]; ok {
				if canon, seen := seenNorm[nk]; seen {
					merged[canon] = kv[eq+1:]
				} else {
					seenNorm[nk] = k
					order = append(order, k)
					merged[k] = kv[eq+1:]
				}
			}
		}
	}

	extraKeys := make([]string, 0, len(extra))
	for k := range extra {
		extraKeys = append(extraKeys, k)
	}
	sort.Strings(extraKeys)

	var dropped []string
	for _, k := range extraKeys {
		nk := envKeyNorm(k)
		if _, ok := allowed[nk]; ok {
			if canon, seen := seenNorm[nk]; seen {
				merged[canon] = extra[k]
			} else {
				seenNorm[nk] = k
				order = append(order, k)
				merged[k] = extra[k]
			}
		} else {
			dropped = append(dropped, k)
		}
	}

	env := make([]string, 0, len(order))
	for _, k := range order {
		env = append(env, k+"="+merged[k])
	}
	return env, dropped
}

const chunkSize = 64 * 1024

func streamChunks(r io.Reader, name string, onChunk OnChunk) bool {
	buf := make([]byte, chunkSize)
	var total int
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if total+n > MaxBytesPerStream {
				n = MaxBytesPerStream - total
				if n > 0 {
					data := make([]byte, n)
					copy(data, buf[:n])
					onChunk(execproto.ExecChunk{Stream: name, Data: data})
				}
				_, _ = io.Copy(io.Discard, r)
				return true
			}
			data := make([]byte, n)
			copy(data, buf[:n])
			onChunk(execproto.ExecChunk{Stream: name, Data: data})
			total += n
		}
		if err != nil {
			return false
		}
	}
}
