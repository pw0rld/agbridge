// Package tools holds the daemon-side implementations of MCP tools.
// Phase 3 ships only `exec`.
package tools

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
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

// Exec runs req and streams chunks via onChunk. execEnabled is the daemon's
// exec capability switch: when false, exec is refused outright (the cwd is no
// longer a sandbox gate — once exec is on, the bound is the daemon's OS user
// + env allowlist). envAllowlist lists environment variable names whose
// current-process value is forwarded to the subprocess; everything else is
// dropped.
func Exec(ctx context.Context, req execproto.ExecRequest, execEnabled bool, envAllowlist []string, onChunk OnChunk) (execproto.ExecComplete, error) {
	if !execEnabled {
		return execproto.ExecComplete{}, ErrExecDisabled
	}
	cctx, cancel := context.WithTimeout(ctx, req.Timeout())
	defer cancel()

	cmd := exec.CommandContext(cctx, req.Cmd, req.Args...)
	cmd.Dir = req.Cwd
	cmd.Env = buildEnv(envAllowlist, req.Env)
	// Put the subprocess in its own process group so we can SIGKILL the
	// entire tree on timeout. Default exec.CommandContext only kills the
	// main PID; children (e.g., `sh -c "sleep 5"` spawns `sleep` as a
	// child) survive and keep stdout/stderr pipes open, deadlocking
	// wg.Wait below.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		// Negative PID targets the process group.
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	// Belt and suspenders: if the children still hold pipes open after
	// Cancel, force-close them after this delay so Wait can return.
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

func buildEnv(allow []string, extra map[string]string) []string {
	allowed := make(map[string]struct{}, len(allow))
	for _, k := range allow {
		allowed[k] = struct{}{}
	}
	env := make([]string, 0, len(allow)+len(extra))
	for _, kv := range osEnviron() {
		if eq := strings.IndexByte(kv, '='); eq >= 0 {
			if _, ok := allowed[kv[:eq]]; ok {
				env = append(env, kv)
			}
		}
	}
	for k, v := range extra {
		if _, ok := allowed[k]; ok {
			env = append(env, k+"="+v)
		}
	}
	return env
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
