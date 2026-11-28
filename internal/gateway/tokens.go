package gateway

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/pw0rld/agbridge/internal/auth"
	"github.com/pw0rld/agbridge/internal/state"
)

// ErrInvalidToken indicates that an enrollment token was missing, unknown,
// already consumed, or expired.
var ErrInvalidToken = errors.New("tokens: invalid token")

// Token is a one-shot enrollment credential. Issue() returns the plaintext
// Token once to the caller; on disk only TokenHash and TokenPrefix are stored.
type Token struct {
	Token       string        `json:"token,omitempty"`
	TokenHash   string        `json:"token_hash,omitempty"`
	TokenPrefix string        `json:"token_prefix,omitempty"`
	Role        string        `json:"role"`              // "bridge" | "daemon"
	Name        string        `json:"name"`              // device name
	Target      string        `json:"target,omitempty"`  // bridge only: first target daemon (compat)
	Targets     []string      `json:"targets,omitempty"` // bridge only: all authorized target daemons
	Policy      *DaemonPolicy `json:"policy,omitempty"`  // daemon only
	ExpiresAt   time.Time     `json:"expires_at"`
	Used        bool          `json:"used"`
	UsedAt      time.Time     `json:"used_at,omitempty"`
}

// DisplayPrefix returns a non-secret display identifier for operator listings.
func (t Token) DisplayPrefix() string {
	if t.TokenPrefix != "" {
		return t.TokenPrefix
	}
	return formatTokenPrefix(t.Token)
}

func formatTokenPrefix(plain string) string {
	if len(plain) > 12 {
		return plain[:12] + "…"
	}
	return plain
}

// DaemonPolicy is pre-set by the gateway operator at issue-token time.
// Daemon enroll request cannot widen these (v0.2 may add shrinking).
type DaemonPolicy struct {
	ExecEnabled          bool     `json:"exec_enabled,omitempty"`
	EnvAllowlist         []string `json:"env_allowlist,omitempty"`
	ForbiddenPorts       []int    `json:"forbidden_ports,omitempty"`
	AllowedBridgePubkeys []string `json:"allowed_bridge_pubkeys,omitempty"`
	DefaultWorkingDir    string   `json:"default_working_dir,omitempty"`
	// Strict, when true, forces the daemon into e2e_mode=required and
	// rejects bridges whose pubkey isn't in AllowedBridgePubkeys.
	Strict bool `json:"strict,omitempty"`
}

// TokenRequest is the input to Issue().
type TokenRequest struct {
	Role    string
	Name    string
	Target  string   // single-target shorthand (compat); folded into Targets
	Targets []string // all target daemons a bridge may reach
	Policy  *DaemonPolicy
	TTL     time.Duration
}

// TokenStore is the gateway-side enrollment-token registry.
// Backed by a single JSON file protected by cross-process file locks and
// atomic tmp+rename writes.
type TokenStore struct {
	path string
	mu   sync.Mutex
	toks map[string]*Token
}

// NewTokenStore opens or creates a token JSON file at path.
func NewTokenStore(path string) (*TokenStore, error) {
	s := &TokenStore{path: path, toks: map[string]*Token{}}
	err := s.withLock(func() error {
		if err := s.reloadLocked(); err != nil {
			return fmt.Errorf("tokens: parse %s: %w", path, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (s *TokenStore) withLock(fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path == "" {
		return fn()
	}
	return state.WithFileLock(s.path, fn)
}

// Issue creates and persists a new hashed token, returning the one-time
// plaintext secret in the returned Token.Token field.
func (s *TokenStore) Issue(req TokenRequest) (*Token, error) {
	if req.Role != "bridge" && req.Role != "daemon" {
		return nil, fmt.Errorf("tokens: role must be bridge or daemon, got %q", req.Role)
	}
	if req.Name == "" {
		return nil, errors.New("tokens: name required")
	}
	if req.Role == "bridge" {
		targets := req.Targets
		if len(targets) == 0 && req.Target != "" {
			targets = []string{req.Target}
		}
		if len(targets) == 0 {
			return nil, errors.New("tokens: target daemon required for bridge tokens")
		}
		req.Targets = append([]string(nil), targets...)
		req.Target = targets[0]
	}
	if req.TTL <= 0 {
		req.TTL = 15 * time.Minute
	}
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	plain := "et_" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	hash := "sha256:" + auth.SHA256Hex([]byte(plain))
	prefix := formatTokenPrefix(plain)

	stored := &Token{
		TokenHash:   hash,
		TokenPrefix: prefix,
		Role:        req.Role,
		Name:        req.Name,
		Target:      req.Target,
		Targets:     req.Targets,
		Policy:      req.Policy,
		ExpiresAt:   time.Now().Add(req.TTL),
	}

	err := s.withLock(func() error {
		if err := s.reloadLocked(); err != nil {
			return err
		}
		s.toks[hash] = stored
		return s.flushLocked()
	})
	if err != nil {
		return nil, err
	}
	ret := *stored
	ret.Token = plain
	return &ret, nil
}

// Consume validates and marks a token used unconditionally.
func (s *TokenStore) Consume(t string) (*Token, error) {
	return s.ConsumeWithCheck(t, nil)
}

// ConsumeWithCheck validates that t exists, is unused, and has not expired,
// then runs check(tok) while holding the store lock. Only when check returns
// nil is the token marked Used and persisted. Token validation failures wrap
// ErrInvalidToken.
func (s *TokenStore) ConsumeWithCheck(t string, check func(*Token) error) (*Token, error) {
	if t == "" {
		return nil, fmt.Errorf("%w: empty", ErrInvalidToken)
	}
	var out Token
	err := s.withLock(func() error {
		if err := s.reloadLocked(); err != nil {
			return err
		}
		matchKey, tok, ok := s.findLocked(t)
		if !ok {
			return fmt.Errorf("%w: not found", ErrInvalidToken)
		}
		if tok.Used {
			return fmt.Errorf("%w: already used", ErrInvalidToken)
		}
		if time.Now().After(tok.ExpiresAt) {
			return fmt.Errorf("%w: expired", ErrInvalidToken)
		}
		normalizeTokenTargets(tok)

		candidate := cloneToken(tok)
		if check != nil {
			if err := check(&candidate); err != nil {
				return err
			}
		}

		tok.Used = true
		tok.UsedAt = time.Now()
		// Upgrade any legacy plaintext entry to hashed storage on consumption.
		if tok.TokenHash == "" {
			delete(s.toks, matchKey)
			tok.TokenHash = "sha256:" + auth.SHA256Hex([]byte(t))
			tok.TokenPrefix = formatTokenPrefix(t)
			tok.Token = ""
			s.toks[tok.TokenHash] = tok
		}
		if err := s.flushLocked(); err != nil {
			return err
		}
		out = cloneToken(tok)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *TokenStore) findLocked(plain string) (string, *Token, bool) {
	var matchedKey string
	var matchedTok *Token
	for k, candidate := range s.toks {
		if candidate == nil {
			continue
		}
		if candidate.TokenHash != "" {
			if auth.SecretMatches(plain, candidate.TokenHash) {
				matchedKey = k
				matchedTok = candidate
			}
		} else if candidate.Token != "" {
			if subtle.ConstantTimeCompare([]byte(candidate.Token), []byte(plain)) == 1 {
				matchedKey = k
				matchedTok = candidate
			}
		}
	}
	if matchedTok == nil {
		return "", nil, false
	}
	return matchedKey, matchedTok, true
}

func normalizeTokenTargets(tok *Token) {
	if tok.Role == "bridge" && len(tok.Targets) == 0 && tok.Target != "" {
		tok.Targets = []string{tok.Target}
	}
}

func cloneToken(t *Token) Token {
	out := *t
	if t.Targets != nil {
		out.Targets = append([]string(nil), t.Targets...)
	}
	if t.Policy != nil {
		cp := *t.Policy
		if t.Policy.EnvAllowlist != nil {
			cp.EnvAllowlist = append([]string(nil), t.Policy.EnvAllowlist...)
		}
		if t.Policy.ForbiddenPorts != nil {
			cp.ForbiddenPorts = append([]int(nil), t.Policy.ForbiddenPorts...)
		}
		if t.Policy.AllowedBridgePubkeys != nil {
			cp.AllowedBridgePubkeys = append([]string(nil), t.Policy.AllowedBridgePubkeys...)
		}
		out.Policy = &cp
	}
	return out
}

// reloadLocked re-reads tokens.json into s.toks. Callers must hold s.mu and file lock.
func (s *TokenStore) reloadLocked() error {
	if s.path == "" {
		return nil
	}
	b, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			s.toks = map[string]*Token{}
			return nil
		}
		return err
	}
	if len(b) == 0 {
		s.toks = map[string]*Token{}
		return nil
	}
	fresh := map[string]*Token{}
	if err := json.Unmarshal(b, &fresh); err != nil {
		return err
	}
	for _, tok := range fresh {
		if tok != nil {
			normalizeTokenTargets(tok)
		}
	}
	s.toks = fresh
	return nil
}

// GC removes used + expired tokens older than retention.
func (s *TokenStore) GC(retention time.Duration) error {
	return s.withLock(func() error {
		if err := s.reloadLocked(); err != nil {
			return err
		}
		cutoff := time.Now().Add(-retention)
		for k, t := range s.toks {
			if t.Used && t.UsedAt.Before(cutoff) {
				delete(s.toks, k)
			}
			if !t.Used && t.ExpiresAt.Before(cutoff) {
				delete(s.toks, k)
			}
		}
		return s.flushLocked()
	})
}

// List refreshes from disk under lock and returns a copy of all known tokens.
func (s *TokenStore) List() []Token {
	var out []Token
	_ = s.withLock(func() error {
		_ = s.reloadLocked()
		out = make([]Token, 0, len(s.toks))
		for _, t := range s.toks {
			if t == nil {
				continue
			}
			cp := cloneToken(t)
			cp.Token = "" // never expose raw plaintext tokens in listings
			if cp.TokenPrefix == "" && t.Token != "" {
				cp.TokenPrefix = formatTokenPrefix(t.Token)
			}
			out = append(out, cp)
		}
		return nil
	})
	return out
}

func (s *TokenStore) flushLocked() error {
	if s.path == "" {
		return nil
	}
	dir := filepath.Dir(s.path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".tokens-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	// Ensure no entry carries plaintext Token to disk.
	clean := make(map[string]*Token, len(s.toks))
	for k, v := range s.toks {
		if v == nil {
			continue
		}
		cp := cloneToken(v)
		if cp.Token != "" {
			if cp.TokenHash == "" {
				cp.TokenHash = "sha256:" + auth.SHA256Hex([]byte(cp.Token))
			}
			if cp.TokenPrefix == "" {
				cp.TokenPrefix = formatTokenPrefix(cp.Token)
			}
			cp.Token = ""
			k = cp.TokenHash
		}
		clean[k] = &cp
	}
	s.toks = clean

	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	if err := enc.Encode(clean); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	_ = state.PreserveFileOwner(tmp, s.path)
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, s.path)
}
