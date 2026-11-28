package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/pw0rld/agbridge/internal/auth"
)

func TestKeygenHumanOutput(t *testing.T) {
	if testing.Short() {
		t.Skip("binary test: skipping in -short mode")
	}
	bin := ensureBinary(t)
	out, err := exec.Command(bin, "keygen").Output()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines, got %d: %q", len(lines), out)
	}
	if !strings.HasPrefix(lines[0], "secret: ") {
		t.Errorf("line 0 missing secret: prefix: %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], "hash:   sha256:") {
		t.Errorf("line 1 missing hash: sha256: prefix: %q", lines[1])
	}
}

func TestKeygenJSONOutputCrossChecks(t *testing.T) {
	if testing.Short() {
		t.Skip("binary test: skipping in -short mode")
	}
	bin := ensureBinary(t)
	for _, args := range [][]string{{"keygen", "--json"}, {"--json", "keygen"}} {
		out, err := exec.Command(bin, args...).Output()
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		var got map[string]any
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("json decode: %v: %q", err, out)
		}
		if got["_schema"] != float64(1) {
			t.Fatalf("missing _schema=1: %+v", got)
		}
		secret, _ := got["secret"].(string)
		hash, _ := got["hash"].(string)
		if secret == "" || !strings.HasPrefix(hash, "sha256:") {
			t.Fatalf("malformed output: %+v", got)
		}
		expected := "sha256:" + auth.SHA256Hex([]byte(secret))
		if hash != expected {
			t.Errorf("hash != sha256(secret): got %q, recomputed %q", hash, expected)
		}
	}
}

func TestKeygenProducesUniqueSecrets(t *testing.T) {
	if testing.Short() {
		t.Skip("binary test: skipping in -short mode")
	}
	bin := ensureBinary(t)
	seen := map[string]struct{}{}
	for i := 0; i < 5; i++ {
		out, err := exec.Command(bin, "keygen", "--json").Output()
		if err != nil {
			t.Fatalf("keygen: %v", err)
		}
		var got map[string]any
		_ = json.Unmarshal(out, &got)
		sec, _ := got["secret"].(string)
		if _, dup := seen[sec]; dup {
			t.Fatalf("duplicate secret across runs: %q", sec)
		}
		seen[sec] = struct{}{}
	}
}

// TestKeygenNoiseOutRedactsPrivateByDefault verifies S-11: when --out is given,
// private_b64 is NOT echoed to stdout in either human or --json mode unless
// --print-private is explicitly set; when --out is empty, both keys print.
func TestKeygenNoiseOutRedactsPrivateByDefault(t *testing.T) {
	prev := g
	defer func() { g = prev }()

	runCmd := func(args ...string) (string, error) {
		prevInner := g
		defer func() { g = prevInner }()
		root := newRootCmd()
		var out, errBuf bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&errBuf)
		root.SetArgs(args)
		err := executeRoot(root)
		return out.String(), err
	}

	// 1. --out without --print-private (human mode)
	keyFile1 := filepath.Join(t.TempDir(), "noise1.key")
	humanOut, err := runCmd("keygen", "--type", "noise", "--out", keyFile1)
	if err != nil {
		t.Fatalf("keygen --out human: %v", err)
	}
	if strings.Contains(humanOut, "private_b64") {
		t.Fatalf("expected private_b64 omitted when --out is set, got:\n%s", humanOut)
	}
	if !strings.Contains(humanOut, "public_b64:") || !strings.Contains(humanOut, keyFile1) {
		t.Fatalf("expected public_b64 and out path in human output:\n%s", humanOut)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(keyFile1); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("key file perms = %v, err = %v", info, err)
		}
	}

	// 2. --out without --print-private (--json mode)
	keyFile2 := filepath.Join(t.TempDir(), "noise2.key")
	jsonOut, err := runCmd("--json", "keygen", "--type", "noise", "--out", keyFile2)
	if err != nil {
		t.Fatalf("keygen --out json: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(jsonOut), &parsed); err != nil {
		t.Fatalf("unmarshal: %v (%q)", err, jsonOut)
	}
	if parsed["_schema"] != float64(1) {
		t.Fatalf("missing _schema=1: %+v", parsed)
	}
	if _, leaked := parsed["private_b64"]; leaked {
		t.Fatalf("private_b64 leaked in --json when --out is set: %+v", parsed)
	}
	if parsed["public_b64"] == "" || parsed["saved_to"] != keyFile2 {
		t.Fatalf("missing public_b64 or saved_to: %+v", parsed)
	}

	// 3. --out WITH --print-private (--json mode)
	keyFile3 := filepath.Join(t.TempDir(), "noise3.key")
	jsonWithPriv, err := runCmd("keygen", "--type", "noise", "--out", keyFile3, "--print-private", "--json")
	if err != nil {
		t.Fatalf("keygen --print-private: %v", err)
	}
	var parsedPriv map[string]any
	if err := json.Unmarshal([]byte(jsonWithPriv), &parsedPriv); err != nil {
		t.Fatal(err)
	}
	if parsedPriv["private_b64"] == "" || parsedPriv["public_b64"] == "" || parsedPriv["saved_to"] != keyFile3 {
		t.Fatalf("expected private_b64 + public_b64 + saved_to with --print-private: %+v", parsedPriv)
	}

	// 4. Empty --out continues printing both keys
	stdoutOnly, err := runCmd("keygen", "--type", "noise", "--json")
	if err != nil {
		t.Fatalf("keygen stdout-only: %v", err)
	}
	var parsedStdout map[string]any
	if err := json.Unmarshal([]byte(stdoutOnly), &parsedStdout); err != nil {
		t.Fatal(err)
	}
	if parsedStdout["private_b64"] == "" || parsedStdout["public_b64"] == "" {
		t.Fatalf("stdout-only keygen must include both keys: %+v", parsedStdout)
	}
}
