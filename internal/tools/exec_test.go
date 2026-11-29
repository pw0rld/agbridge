package tools

import (
	"context"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/execproto"
)

func shellCommand(unixScript, winScript string) (string, []string) {
	if runtime.GOOS == "windows" {
		return "cmd.exe", []string{"/c", winScript}
	}
	return "/bin/sh", []string{"-c", unixScript}
}

func TestExecEchoSuccess(t *testing.T) {
	tmp := t.TempDir()
	bin, args := shellCommand("echo hello && echo bad >&2", "echo hello&& echo bad 1>&2")
	req := execproto.ExecRequest{
		Cmd:       bin,
		Args:      args,
		Cwd:       tmp,
		TimeoutMs: 5000,
	}
	var stdout, stderr strings.Builder
	collect := func(c execproto.ExecChunk) {
		switch c.Stream {
		case "stdout":
			stdout.Write(c.Data)
		case "stderr":
			stderr.Write(c.Data)
		}
	}
	complete, err := Exec(context.Background(), req, true, []string{"PATH", "SystemRoot"}, collect)
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if complete.ExitCode != 0 {
		t.Errorf("exit code: %d", complete.ExitCode)
	}
	if !strings.Contains(stdout.String(), "hello") {
		t.Errorf("stdout: %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "bad") {
		t.Errorf("stderr: %q", stderr.String())
	}
}

func TestExecDisabledRefused(t *testing.T) {
	bin, args := shellCommand("true", "exit /b 0")
	req := execproto.ExecRequest{
		Cmd:       bin,
		Args:      args,
		Cwd:       t.TempDir(),
		TimeoutMs: 1000,
	}
	_, err := Exec(context.Background(), req, false, nil, func(execproto.ExecChunk) {})
	if err != ErrExecDisabled {
		t.Errorf("expected ErrExecDisabled, got %v", err)
	}
}

func TestExecTimeoutKills(t *testing.T) {
	tmp := t.TempDir()
	bin, args := shellCommand("sleep 5", "ping -n 6 127.0.0.1 >nul")
	req := execproto.ExecRequest{
		Cmd:       bin,
		Args:      args,
		Cwd:       tmp,
		TimeoutMs: 200,
	}
	start := time.Now()
	complete, err := Exec(context.Background(), req, true, []string{"PATH", "SystemRoot"}, func(execproto.ExecChunk) {})
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if !complete.TimedOut {
		t.Errorf("expected TimedOut=true")
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("did not kill in reasonable time: %v", time.Since(start))
	}
}

func TestExecEnvWhitelist(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("SECRET", "leaked")
	bin, args := shellCommand("echo SECRET=$SECRET", "echo SECRET=%SECRET%")
	req := execproto.ExecRequest{
		Cmd:       bin,
		Args:      args,
		Cwd:       tmp,
		TimeoutMs: 5000,
	}
	var out strings.Builder
	_, err := Exec(context.Background(), req, true, []string{"PATH", "SystemRoot"}, func(c execproto.ExecChunk) {
		if c.Stream == "stdout" {
			out.Write(c.Data)
		}
	})
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if strings.Contains(out.String(), "leaked") {
		t.Errorf("env whitelist failed: %q", out.String())
	}
}

func TestExecDroppedEnvSorted(t *testing.T) {
	tmp := t.TempDir()
	bin, args := shellCommand("echo ALLOWED=$ALLOWED DROPPED=$Z_SECRET", "echo ALLOWED=%ALLOWED% DROPPED=%Z_SECRET%")
	req := execproto.ExecRequest{
		Cmd:  bin,
		Args: args,
		Cwd:  tmp,
		Env: map[string]string{
			"Z_SECRET": "nope",
			"A_SECRET": "nope2",
			"ALLOWED":  "yes_val",
		},
		TimeoutMs: 5000,
	}
	var out strings.Builder
	complete, err := ExecContext(context.Background(), req, true, []string{"PATH", "SystemRoot", "ALLOWED"}, func(c execproto.ExecChunk) {
		if c.Stream == "stdout" {
			out.Write(c.Data)
		}
	})
	if err != nil {
		t.Fatalf("ExecContext: %v", err)
	}
	wantDropped := []string{"A_SECRET", "Z_SECRET"}
	if !reflect.DeepEqual(complete.DroppedEnv, wantDropped) {
		t.Errorf("DroppedEnv = %v, want %v", complete.DroppedEnv, wantDropped)
	}
	if !strings.Contains(out.String(), "ALLOWED=yes_val") {
		t.Errorf("expected ALLOWED=yes_val in stdout, got %q", out.String())
	}
	if strings.Contains(out.String(), "nope") {
		t.Errorf("dropped env leaked into subprocess: %q", out.String())
	}
}
