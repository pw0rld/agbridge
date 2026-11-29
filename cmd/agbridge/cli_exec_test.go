//go:build !windows

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/tools"
)

func TestExecLiveAgainstFixture(t *testing.T) {
	tmpDir := t.TempDir()
	env := setupPhase4(t, &config.DaemonConfig{
		ExecEnabled:  true,
		EnvAllowlist: []string{"PATH"},
	})
	opts := env.newCLIOpts()
	prev := g
	g.timeout = 5 * time.Second
	defer func() { g = prev }()

	var stdoutBuf, stderrBuf bytes.Buffer
	cmd := newExecCmd()
	cmd.SetOut(&stdoutBuf)
	cmd.SetErr(&stderrBuf)
	cmd.SetContext(env.ctx)

	if err := runExec(cmd, []string{"/bin/echo", "ok"}, tmpDir, nil, 5000, opts); err != nil {
		t.Fatalf("exec: %v", err)
	}
	if !strings.Contains(stdoutBuf.String(), "ok") {
		t.Errorf("stdout missing %q: %q", "ok", stdoutBuf.String())
	}
}

func TestExecJSONShape(t *testing.T) {
	tmpDir := t.TempDir()
	env := setupPhase4(t, &config.DaemonConfig{
		ExecEnabled:  true,
		EnvAllowlist: []string{"PATH"},
	})
	opts := env.newCLIOpts()
	prev := g
	g.timeout = 5 * time.Second
	g.json = true
	defer func() { g = prev }()

	var stdoutBuf, stderrBuf bytes.Buffer
	cmd := newExecCmd()
	cmd.SetOut(&stdoutBuf)
	cmd.SetErr(&stderrBuf)
	cmd.SetContext(env.ctx)

	if err := runExec(cmd, []string{"/bin/echo", "ok"}, tmpDir, nil, 5000, opts); err != nil {
		t.Fatalf("exec: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(stdoutBuf.Bytes(), &got); err != nil {
		t.Fatalf("json: %v: %s", err, stdoutBuf.String())
	}
	for _, k := range []string{"_schema", "stdout", "stderr", "exitcode", "duration_ms"} {
		if _, ok := got[k]; !ok {
			t.Errorf("missing %s in JSON: %v", k, got)
		}
	}
	if v, _ := got["exitcode"].(float64); v != 0 {
		t.Errorf("exitcode: got %v want 0", v)
	}
	if sout, _ := got["stdout"].(string); !strings.Contains(sout, "ok") {
		t.Errorf("stdout missing %q: %q", "ok", sout)
	}
}

func TestExecDefaultsCwdToWorkingDir(t *testing.T) {
	tmpDir := t.TempDir()
	env := setupPhase4(t, &config.DaemonConfig{
		ExecEnabled:       true,
		EnvAllowlist:      []string{"PATH"},
		DefaultWorkingDir: tmpDir,
	})
	dir := writeFixtureState(t, env)
	prev := g
	g.stateDir = dir
	g.timeout = 5 * time.Second
	defer func() { g = prev }()
	opts := env.newCLIOpts()

	var stdoutBuf, stderrBuf bytes.Buffer
	cmd := newExecCmd()
	cmd.SetOut(&stdoutBuf)
	cmd.SetErr(&stderrBuf)
	cmd.SetContext(env.ctx)

	if err := runExec(cmd, []string{"/bin/pwd"}, "", nil, 5000, opts); err != nil {
		t.Fatalf("exec: %v", err)
	}
	if !strings.Contains(stdoutBuf.String(), tmpDir) {
		t.Errorf("stdout missing cwd %q: %q", tmpDir, stdoutBuf.String())
	}
}

func TestSplitExecArgsRequiresCommand(t *testing.T) {
	cmd := newExecCmd()
	if err := cmd.ParseFlags([]string{"--"}); err != nil {
		t.Fatalf("ParseFlags: %v", err)
	}
	if _, err := splitExecArgs(cmd, []string{}); err == nil {
		t.Errorf("expected error when no remote command supplied")
	}
}

func TestParseEnvPairs(t *testing.T) {
	out, err := parseEnvPairs([]string{"FOO=bar", "EMPTY="})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if out["FOO"] != "bar" {
		t.Errorf("FOO: got %q", out["FOO"])
	}
	if v, ok := out["EMPTY"]; !ok || v != "" {
		t.Errorf("EMPTY: got %q ok=%v", v, ok)
	}
	if _, err := parseEnvPairs([]string{"BAREKEY"}); err == nil {
		t.Errorf("expected error for bare key")
	}
}

func TestExecTimeoutIncludesConnectionBudget(t *testing.T) {
	prev := g
	defer func() { g = prev }()

	cmd := newRootCmd()
	execCmd, _, err := cmd.Find([]string{"exec"})
	if err != nil {
		t.Fatal(err)
	}
	if got := execCallTimeout(execCmd, 120000); got <= 120*time.Second {
		t.Fatalf("default total timeout = %v; must exceed remote timeout", got)
	}
	if err := execCmd.ParseFlags([]string{"--timeout=60s"}); err != nil {
		t.Fatal(err)
	}
	if got := execCallTimeout(execCmd, 120000); got != 60*time.Second {
		t.Fatalf("explicit total timeout = %v, want 60s", got)
	}
}

func TestExecReportsTruncatedOutputAndExitCode(t *testing.T) {
	env := setupPhase4(t, &config.DaemonConfig{
		ExecEnabled:  true,
		EnvAllowlist: []string{"PATH"},
	})
	old := g
	g.timeout = 10 * time.Second
	g.json = true
	t.Cleanup(func() { g = old })

	var out bytes.Buffer
	cmd := newExecCmd()
	cmd.SetOut(&out)
	cmd.SetContext(env.ctx)
	dir := t.TempDir()
	args := []string{"/bin/sh", "-c", "head -c 2097152 /dev/zero | tr '\\000' x; exit 7"}
	if err := runExec(cmd, args, dir, nil, 5000, env.newCLIOpts()); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Stdout    string `json:"stdout"`
		ExitCode  int    `json:"exitcode"`
		Truncated bool   `json:"truncated"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Stdout) != tools.MaxBytesPerStream || result.ExitCode != 7 || !result.Truncated {
		t.Fatalf("received %d bytes, exit code %d, truncated %v", len(result.Stdout), result.ExitCode, result.Truncated)
	}
}

// TestExecSurfacesDroppedEnvInHumanAndJSON verifies F-6: non-allowlisted --env
// keys emit a clear warning on stderr in human mode and appear under
// "dropped_env" in --json output.
func TestExecSurfacesDroppedEnvInHumanAndJSON(t *testing.T) {
	tmpDir := t.TempDir()
	env := setupPhase4(t, &config.DaemonConfig{
		ExecEnabled:  true,
		EnvAllowlist: []string{"PATH", "LANG"},
	})
	opts := env.newCLIOpts()
	prev := g
	defer func() { g = prev }()

	envVars := map[string]string{
		"LANG":       "C",
		"SECRET_VAR": "should-be-dropped",
	}

	// Human mode
	g.timeout = 5 * time.Second
	g.json = false
	var hOut, hErr bytes.Buffer
	cmd1 := newExecCmd()
	cmd1.SetOut(&hOut)
	cmd1.SetErr(&hErr)
	cmd1.SetContext(env.ctx)
	if err := runExec(cmd1, []string{"/bin/echo", "done"}, tmpDir, envVars, 5000, opts); err != nil {
		t.Fatalf("exec human: %v", err)
	}
	if !strings.Contains(hErr.String(), "SECRET_VAR") || !strings.Contains(hErr.String(), "warning") {
		t.Fatalf("expected dropped_env warning on stderr, got: %q", hErr.String())
	}

	// JSON mode
	g.json = true
	var jOut, jErr bytes.Buffer
	cmd2 := newExecCmd()
	cmd2.SetOut(&jOut)
	cmd2.SetErr(&jErr)
	cmd2.SetContext(env.ctx)
	if err := runExec(cmd2, []string{"/bin/echo", "done"}, tmpDir, envVars, 5000, opts); err != nil {
		t.Fatalf("exec json: %v", err)
	}
	var parsed struct {
		DroppedEnv []string `json:"dropped_env"`
	}
	if err := json.Unmarshal(jOut.Bytes(), &parsed); err != nil {
		t.Fatalf("json decode: %v (%q)", err, jOut.String())
	}
	if len(parsed.DroppedEnv) != 1 || parsed.DroppedEnv[0] != "SECRET_VAR" {
		t.Fatalf("dropped_env = %v, want [SECRET_VAR]", parsed.DroppedEnv)
	}
}
