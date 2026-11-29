package gateway

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"

	"github.com/pw0rld/agbridge/internal/auth"
	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/e2e"
	"github.com/pw0rld/agbridge/internal/state"
)

const maxEnrollBodyBytes = 64 << 10 // 64 KiB

// EnrollRequest is the device-side payload posted to /v1/enroll.
type EnrollRequest struct {
	Token           string `json:"token"`
	DevicePubkeyB64 string `json:"device_pubkey_b64"` // X25519 Noise static pub
}

// EnrollResponse is what the gateway returns on success.
type EnrollResponse struct {
	DeviceID   string `json:"device_id"`
	Name       string `json:"name"`
	APIKey     string `json:"api_key"`
	APIKeyHash string `json:"api_key_hash"`
	GatewayURL string `json:"gateway_url"`
	CertPin    string `json:"cert_pin"`
	E2EMode    string `json:"e2e_mode"`

	// For bridges. TargetDaemon/DaemonPubkey carry the first target for
	// backward compatibility with pre-multi-target clients; Targets
	// carries every authorized daemon and its Noise pubkey.
	TargetDaemon string         `json:"target_daemon,omitempty"`
	DaemonPubkey string         `json:"daemon_pubkey,omitempty"`
	Targets      []EnrollTarget `json:"targets,omitempty"`

	// For daemons:
	ExecEnabled          bool     `json:"exec_enabled,omitempty"`
	EnvAllowlist         []string `json:"env_allowlist,omitempty"`
	ForbiddenPorts       []int    `json:"forbidden_ports,omitempty"`
	AllowedBridgePubkeys []string `json:"allowed_bridge_pubkeys,omitempty"`
	DefaultWorkingDir    string   `json:"default_working_dir,omitempty"`
}

// EnrollTarget binds one authorized daemon's name to its Noise pubkey,
// so a multi-target bridge learns every target it may reach at enroll.
type EnrollTarget struct {
	Name         string `json:"name"`
	DaemonPubkey string `json:"daemon_pubkey"`
}

// EnrollServer is the HTTP handler bundling state + token store + cert pin.
// It owns no goroutines; mount HandleEnroll under /v1/enroll on the
// gateway's shared TLS listener.
type EnrollServer struct {
	Tokens        *TokenStore
	State         *state.GatewayState
	StatePath     string // persists gateway state after each successful enroll; "" disables
	GatewayURL    string // returned to device, e.g. wss://gw.example.com/
	CertPinSource func() string

	// Live, if non-nil, receives newly-enrolled agents/daemons so they
	// take effect without requiring SIGHUP.
	Live *CredRegistry

	// Sessions, if non-nil alongside Live, revokes active sessions whose
	// credential hash was rotated by a re-enrollment.
	Sessions *SessionTable

	mu sync.Mutex
}

// SyncState replaces the in-memory GatewayState snapshot (e.g. after SIGHUP
// or state file reload) so revoked principals cannot be resurrected by later
// enrollments.
func (s *EnrollServer) SyncState(fresh *state.GatewayState) {
	if fresh == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.syncStateLocked(fresh)
}

// WithStateLock runs fn while holding s.mu so external config/state reloads
// (reading gateway-state.json, syncing s.State, and replacing s.Live) serialize
// cleanly with concurrent HandleEnroll requests and cannot overwrite a freshly
// enrolled credential. Inside fn, pass the refreshed state to syncState rather
// than calling SyncState directly.
func (s *EnrollServer) WithStateLock(fn func(syncState func(*state.GatewayState)) error) error {
	if s == nil {
		return fn(func(*state.GatewayState) {})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return fn(s.syncStateLocked)
}

func (s *EnrollServer) syncStateLocked(fresh *state.GatewayState) {
	if fresh == nil {
		return
	}
	cp := cloneGatewayState(fresh)
	if s.State != nil {
		*s.State = *cp
	} else {
		s.State = cp
	}
}

type enrollHTTPError struct {
	status int
	msg    string
}

func (e enrollHTTPError) Error() string { return e.msg }

// HandleEnroll is the http.HandlerFunc registered at POST /v1/enroll.
func (s *EnrollServer) HandleEnroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxEnrollBodyBytes)
	var req EnrollRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "bad JSON: "+err.Error(), http.StatusBadRequest)
		return
	}
	if req.Token == "" || req.DevicePubkeyB64 == "" {
		http.Error(w, "token and device_pubkey_b64 required", http.StatusBadRequest)
		return
	}

	apiKey, err := randomBase64(32)
	if err != nil {
		http.Error(w, "rand: "+err.Error(), http.StatusInternalServerError)
		return
	}
	apiHash := "sha256:" + auth.SHA256Hex([]byte(apiKey))
	devID := "d_" + randHex(16)
	var pin string
	if s.CertPinSource != nil {
		pin = s.CertPinSource()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var (
		resp          EnrollResponse
		replaced      bool
		enrolledRole  string
		enrolledName  string
		bridgeTargets []string
	)

	_, err = s.Tokens.ConsumeWithCheck(req.Token, func(tok *Token) error {
		if _, err := e2e.PubFromBase64(req.DevicePubkeyB64); err != nil {
			return enrollHTTPError{
				status: http.StatusBadRequest,
				msg:    "invalid device_pubkey_b64: " + err.Error(),
			}
		}

		defaultE2E := "required"
		var targets []string
		switch tok.Role {
		case "daemon":
			if tok.Policy != nil {
				for i, pub := range tok.Policy.AllowedBridgePubkeys {
					if _, err := e2e.PubFromBase64(pub); err != nil {
						return enrollHTTPError{
							status: http.StatusBadRequest,
							msg:    fmt.Sprintf("invalid allowed_bridge_pubkeys[%d]: %v", i, err),
						}
					}
				}
				if tok.Policy.Strict && len(tok.Policy.AllowedBridgePubkeys) == 0 {
					return enrollHTTPError{
						status: http.StatusBadRequest,
						msg:    "strict daemon policy requires non-empty allowed_bridge_pubkeys",
					}
				}
			}
			if tok.Policy == nil || (!tok.Policy.Strict && len(tok.Policy.AllowedBridgePubkeys) == 0) {
				defaultE2E = "optional"
			}
		case "bridge":
			targets = append([]string(nil), tok.Targets...)
			if len(targets) == 0 && tok.Target != "" {
				targets = []string{tok.Target}
			}
			if len(targets) == 0 {
				return enrollHTTPError{
					status: http.StatusBadRequest,
					msg:    "bridge token has no authorized target daemons",
				}
			}
		default:
			return enrollHTTPError{status: http.StatusInternalServerError, msg: "unknown role"}
		}

		applyEnroll := func(prior *state.GatewayState) (*state.GatewayState, error) {
			working := s.baseStateFromDisk(prior)
			candidateResp := EnrollResponse{
				DeviceID:   devID,
				Name:       tok.Name,
				APIKey:     apiKey,
				APIKeyHash: apiHash,
				GatewayURL: s.GatewayURL,
				CertPin:    pin,
				E2EMode:    defaultE2E,
			}
			wasReplaced := false

			switch tok.Role {
			case "daemon":
				entry := state.DaemonEntry{
					Name:      tok.Name,
					DeviceID:  devID,
					TokenHash: apiHash,
					NoisePub:  req.DevicePubkeyB64,
				}
				for i, d := range working.Daemons {
					if d.Name == tok.Name {
						working.Daemons[i] = entry
						wasReplaced = true
						break
					}
				}
				if !wasReplaced {
					working.Daemons = append(working.Daemons, entry)
				}
				if tok.Policy != nil {
					candidateResp.ExecEnabled = tok.Policy.ExecEnabled
					candidateResp.EnvAllowlist = append([]string(nil), tok.Policy.EnvAllowlist...)
					if len(candidateResp.EnvAllowlist) == 0 {
						candidateResp.EnvAllowlist = []string{"PATH", "HOME", "LANG"}
					}
					candidateResp.ForbiddenPorts = append([]int(nil), tok.Policy.ForbiddenPorts...)
					candidateResp.AllowedBridgePubkeys = append([]string(nil), tok.Policy.AllowedBridgePubkeys...)
					candidateResp.DefaultWorkingDir = tok.Policy.DefaultWorkingDir
				}

			case "bridge":
				for _, name := range targets {
					var daemonPub string
					for _, d := range working.Daemons {
						if d.Name == name {
							daemonPub = d.NoisePub
							break
						}
					}
					if daemonPub == "" {
						return nil, enrollHTTPError{
							status: http.StatusConflict,
							msg:    fmt.Sprintf("target daemon %q not yet enrolled", name),
						}
					}
					candidateResp.Targets = append(candidateResp.Targets, EnrollTarget{
						Name:         name,
						DaemonPubkey: daemonPub,
					})
				}
				if len(candidateResp.Targets) == 0 {
					return nil, enrollHTTPError{
						status: http.StatusBadRequest,
						msg:    "bridge token resolved zero target daemons",
					}
				}
				entry := state.AgentEntry{
					Name:           tok.Name,
					DeviceID:       devID,
					APIKeyHash:     apiHash,
					AllowedDaemons: append([]string(nil), targets...),
				}
				for i, a := range working.Agents {
					if a.Name == tok.Name {
						working.Agents[i] = entry
						wasReplaced = true
						break
					}
				}
				if !wasReplaced {
					working.Agents = append(working.Agents, entry)
				}
				candidateResp.TargetDaemon = candidateResp.Targets[0].Name
				candidateResp.DaemonPubkey = candidateResp.Targets[0].DaemonPubkey
			}

			resp = candidateResp
			replaced = wasReplaced
			enrolledRole = tok.Role
			enrolledName = tok.Name
			bridgeTargets = targets
			return working, nil
		}

		var updated *state.GatewayState
		if s.StatePath != "" {
			uerr := state.UpdateGateway(s.StatePath, func(prior *state.GatewayState) (*state.GatewayState, error) {
				next, aerr := applyEnroll(prior)
				if aerr != nil {
					return nil, aerr
				}
				updated = next
				return next, nil
			})
			if uerr != nil {
				var httpErr enrollHTTPError
				if errors.As(uerr, &httpErr) {
					return httpErr
				}
				return enrollHTTPError{
					status: http.StatusInternalServerError,
					msg:    "save state: " + uerr.Error(),
				}
			}
		} else {
			var aerr error
			updated, aerr = applyEnroll(nil)
			if aerr != nil {
				return aerr
			}
		}

		if s.State != nil {
			*s.State = *updated
		} else {
			s.State = updated
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrInvalidToken) {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		var httpErr enrollHTTPError
		if errors.As(err, &httpErr) {
			http.Error(w, httpErr.msg, httpErr.status)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	// Push the new credential into the live CredRegistry so subsequent
	// WSS Hello frames find it without a SIGHUP cycle, and immediately
	// revoke any live connections using the superseded credential hash.
	if s.Live != nil {
		switch enrolledRole {
		case "daemon":
			s.Live.AddDaemon(config.DaemonEntry{Name: enrolledName, TokenHash: apiHash})
		case "bridge":
			s.Live.AddAgent(config.AgentEntry{
				Name:           enrolledName,
				APIKeyHash:     apiHash,
				AllowedDaemons: append([]string(nil), bridgeTargets...),
			})
		}
		if replaced && s.Sessions != nil {
			s.Sessions.Revoke(s.Live)
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// baseStateFromDisk returns a mutable GatewayState derived from prior when
// gateway-state.json exists on disk (preserving any static YAML entries with
// empty DeviceID from s.State, while honoring disk-side revocations of enrolled
// devices), or from s.State when gateway-state.json has not been created yet.
func (s *EnrollServer) baseStateFromDisk(prior *state.GatewayState) *state.GatewayState {
	if prior == nil {
		if s.State != nil {
			return cloneGatewayState(s.State)
		}
		return &state.GatewayState{Version: state.CurrentVersion}
	}
	out := cloneGatewayState(prior)
	if s.State == nil {
		return out
	}
	haveAgents := make(map[string]bool, len(out.Agents))
	for _, a := range out.Agents {
		haveAgents[a.Name] = true
	}
	for _, a := range s.State.Agents {
		if a.DeviceID == "" && !haveAgents[a.Name] {
			cp := a
			cp.AllowedDaemons = append([]string(nil), a.AllowedDaemons...)
			out.Agents = append(out.Agents, cp)
		}
	}
	haveDaemons := make(map[string]bool, len(out.Daemons))
	for _, d := range out.Daemons {
		haveDaemons[d.Name] = true
	}
	for _, d := range s.State.Daemons {
		if d.DeviceID == "" && !haveDaemons[d.Name] {
			out.Daemons = append(out.Daemons, d)
		}
	}
	return out
}

func cloneGatewayState(in *state.GatewayState) *state.GatewayState {
	if in == nil {
		return nil
	}
	cp := *in
	if in.Agents != nil {
		cp.Agents = make([]state.AgentEntry, len(in.Agents))
		for i, a := range in.Agents {
			cp.Agents[i] = a
			if a.AllowedDaemons != nil {
				cp.Agents[i].AllowedDaemons = append([]string(nil), a.AllowedDaemons...)
			}
		}
	}
	if in.Daemons != nil {
		cp.Daemons = append([]state.DaemonEntry(nil), in.Daemons...)
	}
	return &cp
}

func randomBase64(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
