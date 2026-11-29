package tools

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/bgproto"
)

func TestBgRegistryLifecycleAndLogs(t *testing.T) {
	reg := NewBgRegistry()
	tmp := t.TempDir()
	bin, args := shellCommand("printf 'line1\\nline2\\nline3\\n' && printf 'err1\\n' >&2", "echo line1&& echo line2&& echo line3&& echo err1 1>&2")

	startResp := reg.StartBg(bgproto.BgExecRequest{
		Action: "start",
		Cmd:    bin,
		Args:   args,
		Cwd:    tmp,
		Label:  "echo-job",
	}, true, []string{"PATH", "SystemRoot"})
	if startResp.Err != "" || startResp.ProcessID == "" {
		t.Fatalf("StartBg failed: %+v", startResp)
	}

	waitFor(t, func() bool {
		st := reg.Status(bgproto.BgExecRequest{Action: "status", ProcessID: startResp.ProcessID})
		return st.State == "exited"
	}, 3*time.Second, "background job exit")

	logs := reg.Logs(bgproto.BgExecRequest{Action: "logs", ProcessID: startResp.ProcessID})
	if !strings.Contains(logs.Stdout, "line2") || !strings.Contains(logs.Stderr, "err1") {
		t.Errorf("unexpected logs: stdout=%q stderr=%q", logs.Stdout, logs.Stderr)
	}

	tail := reg.Logs(bgproto.BgExecRequest{Action: "logs", ProcessID: startResp.ProcessID, TailLines: 1})
	if !strings.Contains(tail.Stdout, "line3") || strings.Contains(tail.Stdout, "line1") {
		t.Errorf("TailLines=1 unexpected stdout: %q", tail.Stdout)
	}

	// Killing an already-exited job must safely return its terminal state without error.
	killAfterExit := reg.Kill(bgproto.BgExecRequest{Action: "kill", ProcessID: startResp.ProcessID, Signal: "KILL"})
	if killAfterExit.Err != "" {
		t.Errorf("Kill on exited job returned error: %+v", killAfterExit)
	}
	if killAfterExit.State != "exited" {
		t.Errorf("Kill on exited job state = %q, want exited", killAfterExit.State)
	}
}

func TestBgRegistryMaxRunningCap(t *testing.T) {
	tmp := t.TempDir()
	reg := NewBgRegistryWithOptions(BgRegistryOptions{
		MaxRunning:  2,
		MaxRetained: 16,
	})
	t.Cleanup(reg.KillAll)

	bin, args := shellCommand("sleep 10", "ping -n 11 127.0.0.1 >nul")

	r1 := reg.StartBg(bgproto.BgExecRequest{Cmd: bin, Args: args, Cwd: tmp}, true, []string{"PATH", "SystemRoot"})
	r2 := reg.StartBg(bgproto.BgExecRequest{Cmd: bin, Args: args, Cwd: tmp}, true, []string{"PATH", "SystemRoot"})
	if r1.Err != "" || r2.Err != "" {
		t.Fatalf("expected first 2 jobs to start: r1=%+v r2=%+v", r1, r2)
	}

	r3 := reg.StartBg(bgproto.BgExecRequest{Cmd: bin, Args: args, Cwd: tmp}, true, []string{"PATH", "SystemRoot"})
	if r3.Err != "resource_exhausted" {
		t.Fatalf("expected 3rd job to fail with resource_exhausted, got %+v", r3)
	}

	// Kill one job, wait for reap, then starting another job must succeed.
	killResp := reg.Kill(bgproto.BgExecRequest{ProcessID: r1.ProcessID, Signal: "KILL"})
	if killResp.Err != "" || killResp.State != "killed" {
		t.Fatalf("Kill r1 failed: %+v", killResp)
	}
	p1, _ := reg.lookup(r1.ProcessID)
	<-p1.done

	r4 := reg.StartBg(bgproto.BgExecRequest{Cmd: bin, Args: args, Cwd: tmp}, true, []string{"PATH", "SystemRoot"})
	if r4.Err != "" {
		t.Fatalf("expected job after freeing slot to succeed, got %+v", r4)
	}
}

func TestBgRegistryMaxRetainedCap(t *testing.T) {
	reg := NewBgRegistryWithOptions(BgRegistryOptions{
		MaxRunning:  8,
		MaxRetained: 3,
	})
	tmp := t.TempDir()
	bin, args := shellCommand("true", "exit /b 0")

	var ids []string
	for i := 0; i < 6; i++ {
		r := reg.StartBg(bgproto.BgExecRequest{Cmd: bin, Args: args, Cwd: tmp}, true, []string{"PATH", "SystemRoot"})
		if r.Err != "" {
			t.Fatalf("job %d start failed: %+v", i, r)
		}
		ids = append(ids, r.ProcessID)
		p, ok := reg.lookup(r.ProcessID)
		if ok {
			<-p.done
		}
		time.Sleep(2 * time.Millisecond)
	}

	list := reg.List()
	if len(list.Processes) != 3 {
		t.Fatalf("retained processes = %d, want 3: %+v", len(list.Processes), list.Processes)
	}
	// Oldest 3 (ids[0..2]) should have been evicted; newest 3 (ids[3..5]) retained.
	present := map[string]bool{}
	for _, p := range list.Processes {
		present[p.ProcessID] = true
	}
	for _, oldID := range ids[:3] {
		if present[oldID] {
			t.Errorf("expected old finished job %s to be evicted", oldID)
		}
	}
	for _, newID := range ids[3:] {
		if !present[newID] {
			t.Errorf("expected recent finished job %s to remain retained", newID)
		}
	}
}

func TestBgRegistryGCLoopEvictsExpiredAndKeepsRunning(t *testing.T) {
	tmp := t.TempDir()
	reg := NewBgRegistryWithOptions(BgRegistryOptions{
		IdleGC:      25 * time.Millisecond,
		MaxRunning:  8,
		MaxRetained: 32,
	})
	t.Cleanup(reg.KillAll)

	ctx, cancel := context.WithCancel(context.Background())
	loopDone := make(chan struct{})
	go func() {
		reg.GCLoop(ctx, 10*time.Millisecond, 25*time.Millisecond)
		close(loopDone)
	}()
	defer func() {
		cancel()
		<-loopDone
	}()

	shortBin, shortArgs := shellCommand("true", "exit /b 0")
	longBin, longArgs := shellCommand("sleep 10", "ping -n 11 127.0.0.1 >nul")

	shortJob := reg.StartBg(bgproto.BgExecRequest{Cmd: shortBin, Args: shortArgs, Cwd: tmp}, true, []string{"PATH", "SystemRoot"})
	longJob := reg.StartBg(bgproto.BgExecRequest{Cmd: longBin, Args: longArgs, Cwd: tmp}, true, []string{"PATH", "SystemRoot"})
	if shortJob.Err != "" || longJob.Err != "" {
		t.Fatalf("StartBg failed: short=%+v long=%+v", shortJob, longJob)
	}

	waitFor(t, func() bool {
		st := reg.Status(bgproto.BgExecRequest{ProcessID: shortJob.ProcessID})
		return st.Err == "not_found"
	}, 2*time.Second, "GCLoop evicts short exited job")

	// Running job must still be tracked and running.
	longSt := reg.Status(bgproto.BgExecRequest{ProcessID: longJob.ProcessID})
	if longSt.State != "running" {
		t.Errorf("running job should survive GC, got %+v", longSt)
	}
}

func TestBgRegistryKillAll(t *testing.T) {
	tmp := t.TempDir()
	reg := NewBgRegistry()
	t.Cleanup(reg.KillAll)
	bin, args := shellCommand("sleep 10", "ping -n 11 127.0.0.1 >nul")

	j1 := reg.StartBg(bgproto.BgExecRequest{Cmd: bin, Args: args, Cwd: tmp}, true, []string{"PATH", "SystemRoot"})
	j2 := reg.StartBg(bgproto.BgExecRequest{Cmd: bin, Args: args, Cwd: tmp}, true, []string{"PATH", "SystemRoot"})
	if j1.Err != "" || j2.Err != "" {
		t.Fatalf("StartBg failed: %+v / %+v", j1, j2)
	}

	// Give shell wrappers (e.g. cmd.exe /c) time to spawn child sleepers so
	// KillAll exercises descendant process-tree termination as well.
	time.Sleep(150 * time.Millisecond)

	start := time.Now()
	reg.KillAll()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("KillAll took too long (%v), child processes may have leaked pipes", elapsed)
	}

	for _, id := range []string{j1.ProcessID, j2.ProcessID} {
		st := reg.Status(bgproto.BgExecRequest{ProcessID: id})
		if st.State != "killed" {
			t.Errorf("job %s state after KillAll = %q, want killed", id, st.State)
		}
	}
}
