package tools

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pw0rld/agbridge/internal/bgproto"
)

// BgBufferCap is the per-stream ring buffer size. Older bytes are dropped
// silently when capacity is exceeded; logs callers see a "truncated" flag.
const BgBufferCap = 1 << 20 // 1 MiB per stream

// BgIdleGC is how long a finished process stays in the registry before
// being garbage-collected by default.
const BgIdleGC = 1 * time.Hour

// BgDefaultGCInterval is the default tick cadence for GCLoop when interval <= 0.
const BgDefaultGCInterval = 5 * time.Minute

// BgDefaultMaxRunning caps concurrent active background processes per daemon.
const BgDefaultMaxRunning = 32

// BgDefaultMaxRetained caps finished background processes retained in memory.
const BgDefaultMaxRetained = 128

// bgBuffer is a fixed-cap append-with-drop buffer. Tracks total bytes
// ever written so callers can request "give me everything since byte
// offset X" — bytes too old to still be retained surface as truncated.
type bgBuffer struct {
	mu      sync.Mutex
	data    []byte
	cap     int
	written int64
}

func newBgBuffer(cap int) *bgBuffer { return &bgBuffer{cap: cap} }

func (b *bgBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.written += int64(len(p))
	b.data = append(b.data, p...)
	if len(b.data) > b.cap {
		b.data = b.data[len(b.data)-b.cap:]
	}
	return len(p), nil
}

// SinceOffset returns retained bytes whose effective offset is >= offset,
// the current total-written counter (so the caller can pass it back next
// poll), and whether any older data was dropped (i.e. offset preceded
// the retained window).
func (b *bgBuffer) SinceOffset(offset int64) ([]byte, int64, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if offset >= b.written {
		return nil, b.written, false
	}
	bufStart := b.written - int64(len(b.data))
	truncated := offset < bufStart
	sliceStart := int64(0)
	if !truncated {
		sliceStart = offset - bufStart
	}
	out := make([]byte, int64(len(b.data))-sliceStart)
	copy(out, b.data[sliceStart:])
	return out, b.written, truncated
}

// Tail returns the last N lines (newline-terminated). If the buffer
// contains fewer than N lines, returns whatever it has.
func (b *bgBuffer) Tail(n int) ([]byte, int64, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n <= 0 || len(b.data) == 0 {
		return nil, b.written, false
	}
	cnt := 0
	for i := len(b.data) - 1; i >= 0; i-- {
		if b.data[i] == '\n' {
			cnt++
			if cnt > n {
				out := make([]byte, len(b.data)-(i+1))
				copy(out, b.data[i+1:])
				return out, b.written, b.written > int64(len(b.data))
			}
		}
	}
	out := append([]byte(nil), b.data...)
	return out, b.written, b.written > int64(len(b.data))
}

// BgProcess is one tracked background process. Public fields are read
// under p.mu; clients should use BgRegistry methods rather than touching
// directly.
type BgProcess struct {
	ID        string
	Label     string
	Cmd       string
	Args      []string
	Cwd       string
	Process   *os.Process
	Stdout    *bgBuffer
	Stderr    *bgBuffer
	StartedAt time.Time

	mu           sync.Mutex
	state        string // "running" | "exited" | "killed" | "failed"
	reaped       bool   // true once cmd.Wait() has reaped the OS child
	exitcode     int
	endedAt      time.Time
	lastOutputAt time.Time
	done         chan struct{}
}

// BgRegistryOptions configures lifecycle and capacity bounds on BgRegistry.
type BgRegistryOptions struct {
	IdleGC      time.Duration
	MaxRunning  int
	MaxRetained int
}

// BgRegistry holds in-flight + recently-finished processes. Concurrency-safe.
// Lock ordering: always acquire r.mu BEFORE p.mu, never the reverse.
type BgRegistry struct {
	mu          sync.Mutex
	processes   map[string]*BgProcess
	starting    int
	idleGC      time.Duration
	maxRunning  int
	maxRetained int
}

// NewBgRegistry creates an empty registry with default limits
// (32 running, 128 retained, 1h idle GC TTL).
func NewBgRegistry() *BgRegistry {
	return NewBgRegistryWithOptions(BgRegistryOptions{})
}

// NewBgRegistryWithOptions creates an empty registry with custom bounds.
// Zero or negative fields fall back to package defaults.
func NewBgRegistryWithOptions(opts BgRegistryOptions) *BgRegistry {
	idle := opts.IdleGC
	if idle <= 0 {
		idle = BgIdleGC
	}
	maxRun := opts.MaxRunning
	if maxRun <= 0 {
		maxRun = BgDefaultMaxRunning
	}
	maxRet := opts.MaxRetained
	if maxRet <= 0 {
		maxRet = BgDefaultMaxRetained
	}
	return &BgRegistry{
		processes:   make(map[string]*BgProcess),
		idleGC:      idle,
		maxRunning:  maxRun,
		maxRetained: maxRet,
	}
}

// genProcessID returns a fresh "p_<hex8>" identifier.
func genProcessID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return "p_" + hex.EncodeToString(b[:])
}

// StartBg spawns a new background process and registers it. Returns the
// newly-assigned process_id. execEnabled is the daemon's exec capability
// switch: when false, the spawn is refused outright.
func (r *BgRegistry) StartBg(req bgproto.BgExecRequest, execEnabled bool, envAllowlist []string) bgproto.BgExecResponse {
	if req.Cmd == "" {
		return bgproto.BgExecResponse{Action: "start", Err: "bad_payload", ErrDetail: "cmd required"}
	}
	if req.Cwd == "" {
		return bgproto.BgExecResponse{Action: "start", Err: "bad_payload", ErrDetail: "cwd required"}
	}
	if !execEnabled {
		return bgproto.BgExecResponse{
			Action:    "start",
			Err:       "tool_forbidden",
			ErrDetail: "exec disabled on this daemon",
		}
	}

	if !r.reserveRunningSlot() {
		return bgproto.BgExecResponse{
			Action:    "start",
			Err:       "resource_exhausted",
			ErrDetail: fmt.Sprintf("maximum concurrent background processes (%d) reached", r.maxRunning),
		}
	}
	releaseSlot := func() {
		r.mu.Lock()
		r.starting--
		r.mu.Unlock()
	}

	env, _ := buildEnv(envAllowlist, req.Env)
	cmd := exec.Command(req.Cmd, req.Args...)
	cmd.Dir = req.Cwd
	cmd.Env = env
	configureProcGroup(cmd)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		releaseSlot()
		return bgproto.BgExecResponse{Action: "start", Err: "spawn_failed", ErrDetail: err.Error()}
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		releaseSlot()
		return bgproto.BgExecResponse{Action: "start", Err: "spawn_failed", ErrDetail: err.Error()}
	}

	if err := cmd.Start(); err != nil {
		releaseSlot()
		return bgproto.BgExecResponse{Action: "start", Err: "spawn_failed", ErrDetail: err.Error()}
	}

	proc := &BgProcess{
		ID:        genProcessID(),
		Label:     req.Label,
		Cmd:       req.Cmd,
		Args:      append([]string(nil), req.Args...),
		Cwd:       req.Cwd,
		Process:   cmd.Process,
		Stdout:    newBgBuffer(BgBufferCap),
		Stderr:    newBgBuffer(BgBufferCap),
		StartedAt: time.Now(),
		state:     "running",
		done:      make(chan struct{}),
	}

	r.mu.Lock()
	r.starting--
	r.processes[proc.ID] = proc
	r.evictExcessRetainedLocked()
	r.mu.Unlock()

	var ioWg sync.WaitGroup
	ioWg.Add(2)
	go func() {
		defer ioWg.Done()
		pump(stdout, proc.Stdout, proc)
	}()
	go func() {
		defer ioWg.Done()
		pump(stderr, proc.Stderr, proc)
	}()

	// Drain stdout/stderr before cmd.Wait() closes pipes, then record exit state.
	go func() {
		ioWg.Wait()
		err := cmd.Wait()
		proc.mu.Lock()
		proc.reaped = true
		proc.endedAt = time.Now()
		if proc.state == "killed" {
			// preserve "killed"
		} else if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				proc.state = "exited"
				proc.exitcode = ee.ExitCode()
			} else {
				proc.state = "failed"
				proc.exitcode = -1
			}
		} else {
			proc.state = "exited"
			proc.exitcode = 0
		}
		close(proc.done)
		proc.mu.Unlock()

		r.mu.Lock()
		r.evictExcessRetainedLocked()
		r.mu.Unlock()
	}()

	return bgproto.BgExecResponse{
		Action:    "start",
		ProcessID: proc.ID,
		Label:     proc.Label,
		State:     "running",
		StartedAt: proc.StartedAt.Unix(),
	}
}

func (r *BgRegistry) reserveRunningSlot() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	running := r.starting
	for _, p := range r.processes {
		p.mu.Lock()
		alive := !p.reaped && p.state == "running"
		p.mu.Unlock()
		if alive {
			running++
		}
	}
	if r.maxRunning > 0 && running >= r.maxRunning {
		return false
	}
	r.starting++
	return true
}

func pump(src io.ReadCloser, dst *bgBuffer, proc *BgProcess) {
	defer src.Close()
	rd := bufio.NewReader(src)
	buf := make([]byte, 4096)
	for {
		n, err := rd.Read(buf)
		if n > 0 {
			_, _ = dst.Write(buf[:n])
			proc.mu.Lock()
			proc.lastOutputAt = time.Now()
			proc.mu.Unlock()
		}
		if err != nil {
			return
		}
	}
}

// Status returns a snapshot of the named process.
func (r *BgRegistry) Status(req bgproto.BgExecRequest) bgproto.BgExecResponse {
	proc, ok := r.lookup(req.ProcessID)
	if !ok {
		return bgproto.BgExecResponse{Action: "status", Err: "not_found",
			ErrDetail: "no process named " + req.ProcessID}
	}
	return statusFrom(proc, "status")
}

func statusFrom(p *BgProcess, action string) bgproto.BgExecResponse {
	p.mu.Lock()
	defer p.mu.Unlock()
	resp := bgproto.BgExecResponse{
		Action:    action,
		ProcessID: p.ID,
		Label:     p.Label,
		State:     p.state,
		Exitcode:  p.exitcode,
		StartedAt: p.StartedAt.Unix(),
	}
	if !p.endedAt.IsZero() {
		resp.EndedAt = p.endedAt.Unix()
		resp.DurationMs = p.endedAt.Sub(p.StartedAt).Milliseconds()
	} else {
		resp.DurationMs = time.Since(p.StartedAt).Milliseconds()
	}
	if !p.lastOutputAt.IsZero() {
		resp.LastOutputAt = p.lastOutputAt.Unix()
	}
	return resp
}

// Logs returns retained stdout/stderr per the request's TailLines or
// SinceOffset. When both are zero, returns everything currently buffered.
func (r *BgRegistry) Logs(req bgproto.BgExecRequest) bgproto.BgExecResponse {
	proc, ok := r.lookup(req.ProcessID)
	if !ok {
		return bgproto.BgExecResponse{Action: "logs", Err: "not_found",
			ErrDetail: "no process named " + req.ProcessID}
	}
	var (
		outBytes, errBytes []byte
		outOff, errOff     int64
		outTrunc, errTrunc bool
	)
	if req.TailLines > 0 {
		outBytes, outOff, outTrunc = proc.Stdout.Tail(req.TailLines)
		errBytes, errOff, errTrunc = proc.Stderr.Tail(req.TailLines)
	} else {
		outBytes, outOff, outTrunc = proc.Stdout.SinceOffset(req.SinceOffset)
		errBytes, errOff, errTrunc = proc.Stderr.SinceOffset(req.SinceOffset)
	}
	next := outOff
	if errOff > next {
		next = errOff
	}
	return bgproto.BgExecResponse{
		Action:      "logs",
		ProcessID:   proc.ID,
		Stdout:      string(outBytes),
		Stderr:      string(errBytes),
		StdoutTrunc: outTrunc,
		StderrTrunc: errTrunc,
		NextOffset:  next,
	}
}

func normalizeBgSignal(raw string) (string, bool) {
	switch strings.ToUpper(raw) {
	case "", "TERM":
		return "TERM", true
	case "KILL":
		return "KILL", true
	case "INT":
		return "INT", true
	default:
		return "", false
	}
}

// Kill sends a signal to the process group. Default SIGTERM; "KILL" or
// "INT" also supported. Acquires proc.mu and verifies proc.state == "running"
// before signaling to prevent PID-reuse races after cmd.Wait() reaps the child.
func (r *BgRegistry) Kill(req bgproto.BgExecRequest) bgproto.BgExecResponse {
	proc, ok := r.lookup(req.ProcessID)
	if !ok {
		return bgproto.BgExecResponse{Action: "kill", Err: "not_found",
			ErrDetail: "no process named " + req.ProcessID}
	}
	sigName, ok := normalizeBgSignal(req.Signal)
	if !ok {
		return bgproto.BgExecResponse{Action: "kill", Err: "bad_payload",
			ErrDetail: "signal must be TERM, KILL, or INT"}
	}

	proc.mu.Lock()
	if proc.Process == nil {
		proc.mu.Unlock()
		return bgproto.BgExecResponse{Action: "kill", Err: "already_exited"}
	}
	if proc.state != "running" || proc.reaped {
		proc.mu.Unlock()
		return statusFrom(proc, "kill")
	}
	err := killProcGroup(proc.Process, sigName)
	if err != nil {
		if errors.Is(err, os.ErrProcessDone) {
			proc.mu.Unlock()
			<-proc.done
			return statusFrom(proc, "kill")
		}
		proc.mu.Unlock()
		return bgproto.BgExecResponse{Action: "kill", Err: "kill_failed", ErrDetail: err.Error()}
	}
	proc.state = "killed"
	proc.mu.Unlock()
	return statusFrom(proc, "kill")
}

// KillAll terminates all un-reaped background process groups cleanly and waits
// briefly for them to exit. Intended for daemon shutdown.
func (r *BgRegistry) KillAll() {
	r.mu.Lock()
	procs := make([]*BgProcess, 0, len(r.processes))
	for _, p := range r.processes {
		procs = append(procs, p)
	}
	r.mu.Unlock()

	var waitChs []<-chan struct{}
	for _, proc := range procs {
		proc.mu.Lock()
		if !proc.reaped && proc.Process != nil {
			_ = killProcGroup(proc.Process, "KILL")
			proc.state = "killed"
			waitChs = append(waitChs, proc.done)
		}
		proc.mu.Unlock()
	}

	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	for _, ch := range waitChs {
		select {
		case <-ch:
		case <-deadline.C:
			return
		}
	}
}

// List returns a one-line snapshot per registered process.
func (r *BgRegistry) List() bgproto.BgExecResponse {
	r.mu.Lock()
	out := make([]bgproto.BgProcessInfo, 0, len(r.processes))
	for _, p := range r.processes {
		p.mu.Lock()
		info := bgproto.BgProcessInfo{
			ProcessID: p.ID,
			Label:     p.Label,
			Cmd:       p.Cmd,
			State:     p.state,
			Exitcode:  p.exitcode,
			StartedAt: p.StartedAt.Unix(),
		}
		if !p.endedAt.IsZero() {
			info.EndedAt = p.endedAt.Unix()
		}
		p.mu.Unlock()
		out = append(out, info)
	}
	r.mu.Unlock()
	return bgproto.BgExecResponse{Action: "list", Processes: out}
}

func (r *BgRegistry) lookup(id string) (*BgProcess, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.processes[id]
	return p, ok
}

// GCLoop periodically sweeps finished processes older than ttl and enforces
// the retained exited-process cap until ctx is cancelled.
func (r *BgRegistry) GCLoop(ctx context.Context, interval, ttl time.Duration) {
	if interval <= 0 {
		interval = BgDefaultGCInterval
	}
	if ttl <= 0 {
		ttl = r.idleGC
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.gcWithTTL(ttl)
		}
	}
}

// GC drops finished processes idle longer than r.idleGC and enforces
// r.maxRetained.
func (r *BgRegistry) GC() (removed []string) {
	return r.gcWithTTL(r.idleGC)
}

func (r *BgRegistry) gcWithTTL(ttl time.Duration) (removed []string) {
	if ttl <= 0 {
		ttl = r.idleGC
	}
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, p := range r.processes {
		p.mu.Lock()
		isDone := p.reaped || p.state != "running"
		idle := !p.endedAt.IsZero() && now.Sub(p.endedAt) > ttl
		p.mu.Unlock()
		if isDone && idle {
			delete(r.processes, id)
			removed = append(removed, id)
		}
	}
	removed = append(removed, r.evictExcessRetainedLocked()...)
	return removed
}

func (r *BgRegistry) evictExcessRetainedLocked() (removed []string) {
	if r.maxRetained <= 0 {
		return nil
	}
	type finishedEntry struct {
		id      string
		endedAt time.Time
	}
	var finished []finishedEntry
	for id, p := range r.processes {
		p.mu.Lock()
		done := p.reaped && !p.endedAt.IsZero()
		ended := p.endedAt
		p.mu.Unlock()
		if done {
			finished = append(finished, finishedEntry{id: id, endedAt: ended})
		}
	}
	if len(finished) <= r.maxRetained {
		return nil
	}
	sort.Slice(finished, func(i, j int) bool {
		return finished[i].endedAt.Before(finished[j].endedAt)
	})
	excess := len(finished) - r.maxRetained
	for i := 0; i < excess; i++ {
		delete(r.processes, finished[i].id)
		removed = append(removed, finished[i].id)
	}
	return removed
}
