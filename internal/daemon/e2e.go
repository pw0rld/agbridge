package daemon

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/e2e"
	"github.com/pw0rld/agbridge/internal/errcode"
	"github.com/pw0rld/agbridge/internal/proto"
)

// E2EDeps holds the immutable Noise IK responder key material and bridge
// public-key allowlist loaded once at daemon startup and shared across
// reconnects. Nil when cfg.E2EMode == "disabled".
type E2EDeps struct {
	NoiseKey    *e2e.StaticKey
	AllowedPubs [][]byte
	Prologue    []byte
	Mode        string // "optional" | "required"
}

// LoadE2EDeps validates and loads Noise key material + ACL once at startup.
// Returns nil deps when cfg.E2EMode == "disabled".
func LoadE2EDeps(cfg *config.DaemonConfig) (*E2EDeps, error) {
	if cfg == nil || cfg.E2EMode == "disabled" {
		return nil, nil
	}
	sk, err := e2e.LoadStatic(cfg.NoiseStaticKeyPath)
	if err != nil {
		return nil, fmt.Errorf("daemon: load noise static key %q: %w", cfg.NoiseStaticKeyPath, err)
	}
	var pubs [][]byte
	for i, b64 := range cfg.AllowedBridgePubkeys {
		pub, err := e2e.PubFromBase64(b64)
		if err != nil {
			return nil, fmt.Errorf("daemon: allowed_bridge_pubkeys[%d]: %w", i, err)
		}
		pubs = append(pubs, pub)
	}
	return &E2EDeps{
		NoiseKey:    sk,
		AllowedPubs: pubs,
		Prologue:    []byte(fmt.Sprintf("agbridge/v1|%s|%s", cfg.GatewayURL, cfg.DaemonName)),
		Mode:        cfg.E2EMode,
	}, nil
}

// errorFrame builds a structured FrameTypeError using errcode.EncodeFramePayload
// so bridge clients receive consistent JSON error codes and details (A-5).
func errorFrame(reqID, code, detail string) proto.Frame {
	return proto.Frame{
		Type:    proto.FrameTypeError,
		ReqID:   reqID,
		Payload: errcode.EncodeFramePayload(code, detail),
	}
}

// unwrapRoute extracts the inner frame bytes from a Route payload. If a Noise
// session is active the payload is AEAD-decrypted (after stripping the 8-byte
// session_id prefix). When e2e_mode == "required" and no session exists,
// plaintext Route frames are refused outright.
func (s *State) unwrapRoute(payload []byte) ([]byte, error) {
	s.sessionMu.Lock()
	sess := s.session
	sid := s.sessionID
	s.sessionMu.Unlock()

	if sess == nil {
		if s.e2e != nil && s.e2e.Mode == "required" {
			return nil, errors.New("plaintext Route refused under e2e_mode=required")
		}
		return payload, nil
	}
	if len(payload) < 8 {
		return nil, errors.New("route payload too short for sid")
	}
	var got [8]byte
	copy(got[:], payload[:8])
	if got != sid {
		return nil, errors.New("route sid mismatch")
	}
	plain, err := sess.Decrypt(sid[:], payload[8:])
	if err != nil {
		return nil, fmt.Errorf("aead decrypt: %w", err)
	}
	return plain, nil
}

// prepareNoise initializes the Noise session before any Route frames are
// dispatched. The reader sends the response only after any previous lease
// has stopped, preserving the session's identity for every handler.
func (s *State) prepareNoise(f proto.Frame) (proto.Frame, bool) {
	stderr := s.stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	s.sessionMu.Lock()
	hasSess := s.session != nil
	s.sessionMu.Unlock()
	if s.started || hasSess {
		return errorFrame(f.ReqID, "handshake_failed", "noise session already initialized"), false
	}
	if s.e2e == nil {
		return errorFrame(f.ReqID, "e2e_disabled", "e2e encryption disabled on this daemon"), false
	}
	sidBytes, err := hex.DecodeString(f.ReqID)
	if err != nil || len(sidBytes) != 8 {
		_, _ = io.WriteString(stderr, fmt.Sprintf("daemon: NoiseInit bad sid: %v\n", err))
		return errorFrame(f.ReqID, "handshake_failed", "invalid noise session id"), false
	}
	resp, err := e2e.NewResponder(s.e2e.NoiseKey, s.e2e.Prologue)
	if err != nil {
		_, _ = io.WriteString(stderr, fmt.Sprintf("daemon: NewResponder: %v\n", err))
		return errorFrame(f.ReqID, "handshake_failed", "responder init failed"), false
	}
	peer, err := resp.ReadMessage1(f.Payload)
	if err != nil {
		_, _ = io.WriteString(stderr, fmt.Sprintf("daemon: NoiseInit ReadMessage1: %v\n", err))
		return errorFrame(f.ReqID, "handshake_failed", "invalid handshake message"), false
	}
	if !s.PeerAllowed(peer) {
		_, _ = io.WriteString(stderr, "daemon: NoiseInit peer not in allowlist\n")
		return errorFrame(f.ReqID, "handshake_failed", "peer pubkey not in allowlist"), false
	}
	msg2, sess, err := resp.WriteMessage2()
	if err != nil {
		_, _ = io.WriteString(stderr, fmt.Sprintf("daemon: WriteMessage2: %v\n", err))
		return errorFrame(f.ReqID, "handshake_failed", "handshake response failed"), false
	}
	var sid [8]byte
	copy(sid[:], sidBytes)

	s.sessionMu.Lock()
	s.session = sess
	s.sessionID = sid
	s.sessionMu.Unlock()

	return proto.Frame{Type: proto.FrameTypeNoiseResp, ReqID: f.ReqID, Payload: msg2}, true
}

// PeerAllowed enforces zero-trust invariants I2 and I3 on an incoming Noise
// peer static public key.
func (s *State) PeerAllowed(peer []byte) bool {
	if s.e2e == nil {
		return false
	}
	if len(s.e2e.AllowedPubs) == 0 {
		// e2e_mode=required + empty allowlist is rejected at startup, and
		// defense-in-depth (I3) still refuses every peer here unless mode is
		// explicitly "optional".
		return s.e2e.Mode == "optional"
	}
	for _, a := range s.e2e.AllowedPubs {
		if bytes.Equal(a, peer) {
			return true
		}
	}
	return false
}
