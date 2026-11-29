package gateway

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIssueBridgeMultiTarget(t *testing.T) {
	store, err := NewTokenStore(filepath.Join(t.TempDir(), "tokens.json"))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := store.Issue(TokenRequest{Role: "bridge", Name: "laptop", Targets: []string{"lab01", "lab02"}})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	got, err := store.Consume(tok.Token)
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	if len(got.Targets) != 2 || got.Targets[0] != "lab01" || got.Targets[1] != "lab02" {
		t.Fatalf("targets lost: %v", got.Targets)
	}
	if got.Target != "lab01" {
		t.Fatalf("Target compat field = %q, want lab01", got.Target)
	}
}

func TestIssueBridgeSingleTargetNormalizes(t *testing.T) {
	store, err := NewTokenStore(filepath.Join(t.TempDir(), "tokens.json"))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := store.Issue(TokenRequest{Role: "bridge", Name: "laptop", Target: "lab01"})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	got, _ := store.Consume(tok.Token)
	if len(got.Targets) != 1 || got.Targets[0] != "lab01" {
		t.Fatalf("single target not normalized into Targets: %v", got.Targets)
	}
}

func TestIssueBridgeNoTargetFails(t *testing.T) {
	store, err := NewTokenStore(filepath.Join(t.TempDir(), "tokens.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Issue(TokenRequest{Role: "bridge", Name: "laptop"}); err == nil {
		t.Fatal("expected error when bridge has no target")
	}
}

func TestTokenIssueConsume(t *testing.T) {
	dir := t.TempDir()
	store, err := NewTokenStore(filepath.Join(dir, "tokens.json"))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := store.Issue(TokenRequest{
		Role:   "bridge",
		Name:   "test-laptop",
		Target: "lab01",
		TTL:    15 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok.Token, "et_") {
		t.Fatalf("token should start with et_, got %q", tok.Token)
	}
	consumed, err := store.Consume(tok.Token)
	if err != nil {
		t.Fatal(err)
	}
	if consumed.Name != "test-laptop" {
		t.Fatalf("name mismatch: %q", consumed.Name)
	}
	// Second consume must fail (one-shot).
	if _, err := store.Consume(tok.Token); err == nil {
		t.Fatal("expected error on second consume")
	}
}

func TestTokenExpiry(t *testing.T) {
	dir := t.TempDir()
	store, _ := NewTokenStore(filepath.Join(dir, "tokens.json"))
	tok, _ := store.Issue(TokenRequest{Role: "daemon", Name: "lab", TTL: time.Millisecond})
	time.Sleep(5 * time.Millisecond)
	if _, err := store.Consume(tok.Token); err == nil {
		t.Fatal("expected expiry error")
	}
}

func TestTokenPersistAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tokens.json")
	s1, _ := NewTokenStore(path)
	tok, _ := s1.Issue(TokenRequest{Role: "daemon", Name: "lab", TTL: time.Hour})

	s2, err := NewTokenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s2.Consume(tok.Token)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "lab" {
		t.Fatalf("persisted token corrupt: %+v", got)
	}
}

func TestTokenDaemonPolicy(t *testing.T) {
	dir := t.TempDir()
	store, _ := NewTokenStore(filepath.Join(dir, "tokens.json"))
	policy := &DaemonPolicy{
		DefaultWorkingDir: "/home/me/projects",
		ForbiddenPorts:    []int{22},
	}
	tok, _ := store.Issue(TokenRequest{Role: "daemon", Name: "lab", TTL: time.Hour, Policy: policy})
	got, _ := store.Consume(tok.Token)
	if got.Policy == nil || got.Policy.DefaultWorkingDir != "/home/me/projects" {
		t.Fatalf("policy lost: %+v", got.Policy)
	}
}

func TestTokenIssueRejectsBadInput(t *testing.T) {
	dir := t.TempDir()
	store, _ := NewTokenStore(filepath.Join(dir, "tokens.json"))
	if _, err := store.Issue(TokenRequest{Role: "alien", Name: "x"}); err == nil {
		t.Fatal("expected reject for unknown role")
	}
	if _, err := store.Issue(TokenRequest{Role: "bridge", Name: ""}); err == nil {
		t.Fatal("expected reject for empty name")
	}
	if _, err := store.Issue(TokenRequest{Role: "bridge", Name: "x"}); err == nil {
		t.Fatal("expected reject: bridge without target")
	}
}

func TestTokenList(t *testing.T) {
	dir := t.TempDir()
	store, _ := NewTokenStore(filepath.Join(dir, "tokens.json"))
	_, _ = store.Issue(TokenRequest{Role: "daemon", Name: "lab1", TTL: time.Hour})
	_, _ = store.Issue(TokenRequest{Role: "daemon", Name: "lab2", TTL: time.Hour})
	got := store.List()
	if len(got) != 2 {
		t.Fatalf("expected 2 tokens, got %d", len(got))
	}
}

func TestTokenHashedAtRestNoPlaintextOnDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	store, err := NewTokenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := store.Issue(TokenRequest{Role: "daemon", Name: "lab01", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), tok.Token) {
		t.Fatalf("plaintext token %q leaked into tokens.json: %s", tok.Token, string(raw))
	}
	if !strings.Contains(string(raw), "sha256:") {
		t.Fatalf("expected sha256 token_hash on disk, got: %s", string(raw))
	}
	listed := store.List()
	if len(listed) != 1 || listed[0].Token != "" || !strings.HasPrefix(listed[0].DisplayPrefix(), "et_") {
		t.Fatalf("unexpected listed token: %+v", listed)
	}
}

func TestTokenLegacyPlaintextEntryCompatibleAndUpgraded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	legacyPlain := "et_LEGACYPLAINTEXTTOKEN123456"
	legacyMap := map[string]*Token{
		legacyPlain: {
			Token:     legacyPlain,
			Role:      "bridge",
			Name:      "legacy-laptop",
			Target:    "lab01",
			ExpiresAt: time.Now().Add(time.Hour),
		},
	}
	b, _ := json.Marshal(legacyMap)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := NewTokenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.Consume(legacyPlain)
	if err != nil {
		t.Fatalf("Consume legacy token: %v", err)
	}
	if len(got.Targets) != 1 || got.Targets[0] != "lab01" {
		t.Fatalf("legacy Target not normalized into Targets: %+v", got)
	}
	after, _ := os.ReadFile(path)
	if strings.Contains(string(after), legacyPlain) {
		t.Fatalf("legacy plaintext token was not scrubbed on flush: %s", string(after))
	}
}

func TestTokenConsumeWithCheckPreservesTokenOnFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	s1, _ := NewTokenStore(path)
	s2, _ := NewTokenStore(path)

	tok, err := s1.Issue(TokenRequest{Role: "daemon", Name: "lab", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	// Sibling store s2 must see tok via reloadLocked() inside List().
	if len(s2.List()) != 1 {
		t.Fatalf("sibling store List() did not reload tokens.json")
	}

	sentinel := errors.New("precheck failed")
	if _, err := s2.ConsumeWithCheck(tok.Token, func(*Token) error { return sentinel }); !errors.Is(err, sentinel) {
		t.Fatalf("got %v, want sentinel", err)
	}
	// Token must still be usable after failed check!
	if _, err := s2.ConsumeWithCheck(tok.Token, func(*Token) error { return nil }); err != nil {
		t.Fatalf("expected token to remain unconsumed after failed check, got: %v", err)
	}
}
