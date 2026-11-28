//go:build !windows

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/config"
)

func TestCapsLiveAgainstFixture(t *testing.T) {
	env := setupPhase4(t, &config.DaemonConfig{
		DaemonName:        "lab01",
		DefaultWorkingDir: "/tmp",
		EnvAllowlist:      []string{"PATH", "HOME"},
	})
	opts := env.newCLIOpts()
	prev := g
	g.timeout = 5 * time.Second
	defer func() { g = prev }()

	var out bytes.Buffer
	cmd := newCapsCmd()
	cmd.SetOut(&out)
	cmd.SetContext(env.ctx)
	if err := runCaps(cmd, opts); err != nil {
		t.Fatalf("caps: %v", err)
	}
	got := out.String()
	for _, want := range []string{"daemon_name:", "lab01", "default_working_dir", "/tmp"} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q:\n%s", want, got)
		}
	}
}

// TestCapsJSONNeverSerializesNullSlices verifies U-7: empty env_allowlist and
// forbidden_ports serialize as [] rather than JSON null.
func TestCapsJSONNeverSerializesNullSlices(t *testing.T) {
	env := setupPhase4(t, &config.DaemonConfig{
		DaemonName:        "lab01",
		DefaultWorkingDir: "/tmp",
	})
	opts := env.newCLIOpts()
	prev := g
	g.timeout = 5 * time.Second
	g.json = true
	defer func() { g = prev }()

	var out bytes.Buffer
	cmd := newCapsCmd()
	cmd.SetOut(&out)
	cmd.SetContext(env.ctx)
	if err := runCaps(cmd, opts); err != nil {
		t.Fatalf("caps --json: %v", err)
	}
	raw := out.String()
	if strings.Contains(raw, `"forbidden_ports":null`) || strings.Contains(raw, `"env_allowlist":null`) {
		t.Fatalf("caps --json serialized nil slice as null: %s", raw)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	if _, ok := parsed["forbidden_ports"].([]any); !ok {
		t.Fatalf("forbidden_ports not a JSON array: %T (%v)", parsed["forbidden_ports"], parsed["forbidden_ports"])
	}
	if _, ok := parsed["env_allowlist"].([]any); !ok {
		t.Fatalf("env_allowlist not a JSON array: %T (%v)", parsed["env_allowlist"], parsed["env_allowlist"])
	}
}
