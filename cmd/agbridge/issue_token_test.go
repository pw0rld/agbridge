package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pw0rld/agbridge/internal/gateway"
)

func gatewayTokenStore(t *testing.T, cfgPath string) (*gateway.TokenStore, error) {
	t.Helper()
	return gateway.NewTokenStore(filepath.Join(filepath.Dir(cfgPath), "tokens.json"))
}

func writeMinimalGatewayConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "gateway.yaml")
	body := "listen: 127.0.0.1:0\npublic_url: wss://gw.example.com/\naudit_path: " + filepath.Join(dir, "audit.jsonl") + "\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func runIssueTokenCLI(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	old := g
	t.Cleanup(func() { g = old })
	g = globalFlags{timeout: defaultCLITimeout}

	root := newRootCmd()
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs(args)
	err := root.Execute()
	return stdout.String(), stderr.String(), err
}

func validCLITestPubkey(seed byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func TestIssueTokenBridgeRequiresTarget(t *testing.T) {
	cfg := writeMinimalGatewayConfig(t)
	if _, _, err := runIssueTokenCLI(t, "issue-token", "--config", cfg, "--role", "bridge", "--name", "laptop"); err == nil {
		t.Fatal("expected error when bridge has no --target")
	}
}

func TestIssueTokenBridgeAcceptsMultipleTargetsAndRootJSON(t *testing.T) {
	cfg := writeMinimalGatewayConfig(t)
	// Verify root persistent --json works BEFORE the subcommand name (U-4) and emits _schema: 1,
	// and paste_command invokes "$HOME/bin/agbridge" with --tls-mode webpki (U-2).
	stdout, _, err := runIssueTokenCLI(t,
		"--json", "issue-token",
		"--config", cfg,
		"--role", "bridge",
		"--name", "laptop",
		"--target", "lab01",
		"--target", "lab02",
		"--tls-mode", "webpki",
	)
	if err != nil {
		t.Fatalf("execute with two targets: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(stdout), &parsed); err != nil {
		t.Fatalf("parse JSON stdout %q: %v", stdout, err)
	}
	if parsed["_schema"] != float64(1) {
		t.Fatalf("missing _schema=1: %+v", parsed)
	}
	paste, _ := parsed["paste_command"].(string)
	if !strings.Contains(paste, `"$HOME/bin/agbridge" enroll`) {
		t.Fatalf("paste_command missing $HOME/bin/agbridge: %q", paste)
	}
	if !strings.Contains(paste, "--tls-mode webpki") {
		t.Fatalf("paste_command missing --tls-mode webpki: %q", paste)
	}

	store, err := gatewayTokenStore(t, cfg)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, tk := range store.List() {
		if tk.Name == "laptop" {
			found = true
			if len(tk.Targets) != 2 || tk.Targets[0] != "lab01" || tk.Targets[1] != "lab02" {
				t.Fatalf("stored targets = %v, want [lab01 lab02]", tk.Targets)
			}
		}
	}
	if !found {
		t.Fatal("issued token not found in store")
	}
}

func TestIssueTokenDaemonPolicyAndSecurityWarnings(t *testing.T) {
	cfg := writeMinimalGatewayConfig(t)

	// 1. --strict without --allowed-bridge-pubkey must fail fast.
	if _, _, err := runIssueTokenCLI(t,
		"issue-token", "--config", cfg, "--role", "daemon", "--name", "d-bad", "--strict",
	); err == nil {
		t.Fatal("expected error when --strict is set without --allowed-bridge-pubkey")
	}

	// 2. Issuing --exec-enabled without --allowed-bridge-pubkey emits a [SECURITY WARNING] on stderr,
	// while keeping stdout clean JSON when --json is passed.
	stdout, stderr, err := runIssueTokenCLI(t,
		"issue-token", "--config", cfg, "--role", "daemon", "--name", "d-opt", "--exec-enabled", "--json",
	)
	if err != nil {
		t.Fatalf("issue optional daemon token: %v", err)
	}
	if !strings.Contains(stderr, "[SECURITY WARNING]") {
		t.Fatalf("expected security warning on stderr, got %q", stderr)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("stdout was polluted by warning: %v (%q)", err, stdout)
	}

	// 3. Passing --allowed-bridge-pubkey and --env-allowlist populates DaemonPolicy with Strict=true.
	pub := validCLITestPubkey(9)
	_, stderrStrict, err := runIssueTokenCLI(t,
		"issue-token",
		"--config", cfg,
		"--role", "daemon",
		"--name", "d-strict",
		"--exec-enabled",
		"--env-allowlist", "PATH",
		"--env-allowlist", "CUDA_VISIBLE_DEVICES",
		"--allowed-bridge-pubkey", pub,
		"--forbidden-ports", "22",
	)
	if err != nil {
		t.Fatalf("issue strict daemon token: %v", err)
	}
	if strings.Contains(stderrStrict, "[SECURITY WARNING]") {
		t.Fatalf("unexpected optional warning when pubkey pinned: %q", stderrStrict)
	}

	store, err := gatewayTokenStore(t, cfg)
	if err != nil {
		t.Fatal(err)
	}
	list := store.List()
	var strictTok *gateway.Token
	for i := range list {
		if list[i].Name == "d-strict" {
			strictTok = &list[i]
			break
		}
	}
	if strictTok == nil || strictTok.Policy == nil {
		t.Fatalf("d-strict policy missing: %+v", strictTok)
	}
	if !strictTok.Policy.Strict || !strictTok.Policy.ExecEnabled {
		t.Fatalf("expected Strict=true ExecEnabled=true, got %+v", strictTok.Policy)
	}
	if len(strictTok.Policy.AllowedBridgePubkeys) != 1 || strictTok.Policy.AllowedBridgePubkeys[0] != pub {
		t.Fatalf("AllowedBridgePubkeys = %v, want [%s]", strictTok.Policy.AllowedBridgePubkeys, pub)
	}
	if len(strictTok.Policy.EnvAllowlist) != 2 || strictTok.Policy.EnvAllowlist[1] != "CUDA_VISIBLE_DEVICES" {
		t.Fatalf("EnvAllowlist = %v", strictTok.Policy.EnvAllowlist)
	}
}
