package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pw0rld/agbridge/internal/pki"
)

func TestCertGenHumanOutput(t *testing.T) {
	if testing.Short() {
		t.Skip("binary test: skipping in -short mode")
	}
	bin := ensureBinary(t)
	out := t.TempDir()

	cmd := exec.Command(bin, "cert", "gen", "--cn", "gw.example.com", "--days", "30", "--out", out)
	stdout, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("cert gen: %v\n%s", err, stdout)
	}
	if !strings.Contains(string(stdout), "pin:  sha256:") {
		t.Errorf("missing pin in stdout: %s", stdout)
	}

	certPath := filepath.Join(out, "cert.pem")
	keyPath := filepath.Join(out, "key.pem")
	pinPath := filepath.Join(out, "pin.txt")
	if _, err := os.Stat(certPath); err != nil {
		t.Fatalf("cert.pem missing: %v", err)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("key.pem missing: %v", err)
	}
	if _, err := os.Stat(pinPath); err != nil {
		t.Fatalf("pin.txt missing: %v", err)
	}
	certPEM, _ := os.ReadFile(certPath)
	gotPin, err := pki.PinFromCertPEM(certPEM)
	if err != nil {
		t.Fatalf("PinFromCertPEM: %v", err)
	}
	if !strings.Contains(string(stdout), gotPin) {
		t.Errorf("stdout pin doesn't match on-disk pin %q", gotPin)
	}
	pinBytes, _ := os.ReadFile(pinPath)
	if strings.TrimSpace(string(pinBytes)) != gotPin {
		t.Errorf("pin.txt content %q != computed pin %q", string(pinBytes), gotPin)
	}
}

func TestCertGenJSONOutput(t *testing.T) {
	if testing.Short() {
		t.Skip("binary test: skipping in -short mode")
	}
	bin := ensureBinary(t)

	for _, prefixJSON := range []bool{false, true} {
		out := t.TempDir()
		var args []string
		if prefixJSON {
			args = []string{"--json", "cert", "gen", "--cn", "ai.local", "--out", out}
		} else {
			args = []string{"cert", "gen", "--cn", "ai.local", "--out", out, "--json"}
		}
		cmd := exec.Command(bin, args...)
		stdout, err := cmd.Output()
		if err != nil {
			t.Fatalf("cert gen (%v): %v", args, err)
		}
		var got map[string]any
		if err := json.Unmarshal(stdout, &got); err != nil {
			t.Fatalf("json decode: %v: %q", err, stdout)
		}
		if got["_schema"] != float64(1) {
			t.Fatalf("missing _schema=1 in %+v", got)
		}
		for _, k := range []string{"cert", "key", "pin"} {
			s, _ := got[k].(string)
			if s == "" {
				t.Errorf("missing %q in JSON output: %+v", k, got)
			}
		}
		pinStr, _ := got["pin"].(string)
		certStr, _ := got["cert"].(string)
		if !strings.HasPrefix(pinStr, "sha256:") {
			t.Errorf("pin format: %q", pinStr)
		}
		certPEM, _ := os.ReadFile(certStr)
		expected, _ := pki.PinFromCertPEM(certPEM)
		if pinStr != expected {
			t.Errorf("pin mismatch: cli %q vs computed %q", pinStr, expected)
		}
	}
}
