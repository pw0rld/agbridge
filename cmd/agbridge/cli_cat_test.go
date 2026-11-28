//go:build !windows

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/config"
)

func TestCatLiveAgainstFixture(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "hello.txt")
	body := []byte("hello phase2 cat\n")
	if err := os.WriteFile(path, body, 0o644); err != nil {
		t.Fatal(err)
	}

	env := setupPhase4(t, &config.DaemonConfig{
		DefaultWorkingDir: tmpDir,
	})
	opts := env.newCLIOpts()
	prev := g
	g.timeout = 5 * time.Second
	defer func() { g = prev }()

	var out bytes.Buffer
	cmd := newCatCmd()
	cmd.SetOut(&out)
	cmd.SetContext(env.ctx)
	if err := runCat(cmd, path, 0, 0, opts); err != nil {
		t.Fatalf("cat: %v", err)
	}
	if got := out.Bytes(); !bytes.Equal(got, body) {
		t.Errorf("content: got %q want %q", got, body)
	}
}

func TestCatResolvesRelativeToCwd(t *testing.T) {
	tmpDir := t.TempDir()
	body := []byte("hello relative cat\n")
	if err := os.WriteFile(filepath.Join(tmpDir, "rel.txt"), body, 0o644); err != nil {
		t.Fatal(err)
	}

	env := setupPhase4(t, &config.DaemonConfig{
		DefaultWorkingDir: tmpDir,
	})
	dir := writeFixtureState(t, env)
	prev := g
	g.stateDir = dir
	g.timeout = 5 * time.Second
	defer func() { g = prev }()
	opts := env.newCLIOpts()

	var out bytes.Buffer
	cmd := newCatCmd()
	cmd.SetOut(&out)
	cmd.SetContext(env.ctx)
	if err := runCat(cmd, "rel.txt", 0, 0, opts); err != nil {
		t.Fatalf("cat: %v", err)
	}
	if got := out.Bytes(); !bytes.Equal(got, body) {
		t.Errorf("content: got %q want %q", got, body)
	}
}

// TestCatJSONBinarySafeAndUTF8Preserved verifies F-5: binary files emit
// binary=true, encoding="base64", content_b64 without \ufffd corruption, while
// valid UTF-8 text files preserve "content": string.
func TestCatJSONBinarySafeAndUTF8Preserved(t *testing.T) {
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "raw.bin")
	binBody := []byte{0x00, 0xff, 0xfe, 0x80, 0x41, 0x7f}
	if err := os.WriteFile(binPath, binBody, 0o600); err != nil {
		t.Fatal(err)
	}
	txtPath := filepath.Join(tmpDir, "utf8.txt")
	txtBody := "valid utf-8 你好\n"
	if err := os.WriteFile(txtPath, []byte(txtBody), 0o600); err != nil {
		t.Fatal(err)
	}

	env := setupPhase4(t, &config.DaemonConfig{DefaultWorkingDir: tmpDir})
	opts := env.newCLIOpts()
	prev := g
	g.timeout = 5 * time.Second
	g.json = true
	defer func() { g = prev }()

	var binOut bytes.Buffer
	cmd1 := newCatCmd()
	cmd1.SetOut(&binOut)
	cmd1.SetContext(env.ctx)
	if err := runCat(cmd1, binPath, 0, 0, opts); err != nil {
		t.Fatalf("cat binary --json: %v", err)
	}
	if strings.Contains(binOut.String(), `\ufffd`) || strings.ContainsRune(binOut.String(), '\ufffd') {
		t.Fatalf("binary cat --json corrupted bytes with replacement char: %s", binOut.String())
	}
	var parsedBin map[string]any
	if err := json.Unmarshal(binOut.Bytes(), &parsedBin); err != nil {
		t.Fatal(err)
	}
	if parsedBin["binary"] != true || parsedBin["encoding"] != "base64" {
		t.Fatalf("expected binary=true encoding=base64, got %+v", parsedBin)
	}
	if _, hasContent := parsedBin["content"]; hasContent {
		t.Fatalf("binary JSON should omit lossy content field: %+v", parsedBin)
	}
	b64, _ := parsedBin["content_b64"].(string)
	decoded, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || !bytes.Equal(decoded, binBody) {
		t.Fatalf("decoded content_b64 = %x (err=%v), want %x", decoded, err, binBody)
	}

	var txtOut bytes.Buffer
	cmd2 := newCatCmd()
	cmd2.SetOut(&txtOut)
	cmd2.SetContext(env.ctx)
	if err := runCat(cmd2, txtPath, 0, 0, opts); err != nil {
		t.Fatalf("cat utf8 --json: %v", err)
	}
	var parsedTxt map[string]any
	if err := json.Unmarshal(txtOut.Bytes(), &parsedTxt); err != nil {
		t.Fatal(err)
	}
	if parsedTxt["content"] != txtBody {
		t.Fatalf("utf8 content = %q, want %q", parsedTxt["content"], txtBody)
	}
}
