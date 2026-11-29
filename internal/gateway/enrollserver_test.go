package gateway

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/state"
)

func testNoisePubB64(seed byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func newTestEnrollServer(t *testing.T) (*EnrollServer, *TokenStore, *state.GatewayState) {
	t.Helper()
	dir := t.TempDir()
	tokens, _ := NewTokenStore(filepath.Join(dir, "tokens.json"))
	gs := &state.GatewayState{Version: 1, Listen: ":443", AuditPath: "/dev/null"}
	srv := &EnrollServer{
		Tokens:        tokens,
		State:         gs,
		StatePath:     filepath.Join(dir, "state.json"),
		GatewayURL:    "wss://gw.test/",
		CertPinSource: func() string { return "sha256:" + strings.Repeat("a", 64) },
	}
	return srv, tokens, gs
}

func TestEnrollDaemonHappyPath(t *testing.T) {
	srv, tokens, gs := newTestEnrollServer(t)
	pub := testNoisePubB64(1)
	tok, _ := tokens.Issue(TokenRequest{
		Role:   "daemon",
		Name:   "lab01",
		Policy: &DaemonPolicy{DefaultWorkingDir: "/tmp/scratch", ForbiddenPorts: []int{22}},
		TTL:    time.Hour,
	})
	body, _ := json.Marshal(EnrollRequest{
		Token:           tok.Token,
		DevicePubkeyB64: pub,
	})
	r := httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(body))
	w := httptest.NewRecorder()
	srv.HandleEnroll(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status: %d body: %s", w.Code, w.Body.String())
	}
	var resp EnrollResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.APIKey == "" {
		t.Fatal("api_key not returned")
	}
	if resp.Name != "lab01" {
		t.Fatalf("name not returned: %q", resp.Name)
	}
	if resp.E2EMode != "optional" {
		t.Fatalf("E2EMode = %q, want optional", resp.E2EMode)
	}
	if resp.DefaultWorkingDir != "/tmp/scratch" {
		t.Fatalf("DefaultWorkingDir = %q, want /tmp/scratch", resp.DefaultWorkingDir)
	}
	if len(resp.ForbiddenPorts) != 1 || resp.ForbiddenPorts[0] != 22 {
		t.Fatalf("forbidden_ports lost: %+v", resp.ForbiddenPorts)
	}
	if len(gs.Daemons) != 1 || gs.Daemons[0].Name != "lab01" {
		t.Fatalf("daemon not registered: %+v", gs.Daemons)
	}
	if gs.Daemons[0].NoisePub != pub {
		t.Fatalf("noise pub not stored: %q", gs.Daemons[0].NoisePub)
	}
}

func TestEnrollBridgeRequiresDaemonRegisteredAndPreservesToken(t *testing.T) {
	srv, tokens, _ := newTestEnrollServer(t)
	daemonPub := testNoisePubB64(10)
	bridgePub := testNoisePubB64(20)

	tok, _ := tokens.Issue(TokenRequest{Role: "bridge", Name: "laptop", Target: "lab01", TTL: time.Hour})
	body, _ := json.Marshal(EnrollRequest{Token: tok.Token, DevicePubkeyB64: bridgePub})
	r := httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(body))
	w := httptest.NewRecorder()
	srv.HandleEnroll(w, r)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 when target daemon not registered, got %d: %s", w.Code, w.Body.String())
	}

	// Enroll the daemon, then retry with the EXACT SAME one-shot bridge token (F-3).
	dtok, _ := tokens.Issue(TokenRequest{Role: "daemon", Name: "lab01", TTL: time.Hour})
	dbody, _ := json.Marshal(EnrollRequest{Token: dtok.Token, DevicePubkeyB64: daemonPub})
	dw := httptest.NewRecorder()
	srv.HandleEnroll(dw, httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(dbody)))
	if dw.Code != http.StatusOK {
		t.Fatalf("daemon enroll failed: %d %s", dw.Code, dw.Body.String())
	}

	w2 := httptest.NewRecorder()
	srv.HandleEnroll(w2, httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(body)))
	if w2.Code != http.StatusOK {
		t.Fatalf("expected unburned bridge token to succeed after daemon enroll, got %d: %s", w2.Code, w2.Body.String())
	}
}

func TestEnrollBadPubkeyDoesNotConsumeToken(t *testing.T) {
	srv, tokens, _ := newTestEnrollServer(t)
	tok, _ := tokens.Issue(TokenRequest{Role: "daemon", Name: "lab01", TTL: time.Hour})

	badBody, _ := json.Marshal(EnrollRequest{Token: tok.Token, DevicePubkeyB64: "AAA="})
	w1 := httptest.NewRecorder()
	srv.HandleEnroll(w1, httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(badBody)))
	if w1.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid 2-byte pubkey, got %d: %s", w1.Code, w1.Body.String())
	}

	goodBody, _ := json.Marshal(EnrollRequest{Token: tok.Token, DevicePubkeyB64: testNoisePubB64(3)})
	w2 := httptest.NewRecorder()
	srv.HandleEnroll(w2, httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(goodBody)))
	if w2.Code != http.StatusOK {
		t.Fatalf("expected token to remain valid after bad pubkey rejection, got %d: %s", w2.Code, w2.Body.String())
	}
}

func TestEnrollBridgeHappyAfterDaemon(t *testing.T) {
	srv, tokens, gs := newTestEnrollServer(t)
	pub01 := testNoisePubB64(11)
	gs.Daemons = []state.DaemonEntry{{Name: "lab01", DeviceID: "d", NoisePub: pub01}}

	tok, _ := tokens.Issue(TokenRequest{Role: "bridge", Name: "laptop", Target: "lab01", TTL: time.Hour})
	body, _ := json.Marshal(EnrollRequest{Token: tok.Token, DevicePubkeyB64: testNoisePubB64(12)})
	r := httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(body))
	w := httptest.NewRecorder()
	srv.HandleEnroll(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d body %s", w.Code, w.Body.String())
	}
	var resp EnrollResponse
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp.DaemonPubkey != pub01 {
		t.Fatalf("daemon pubkey not propagated: %q", resp.DaemonPubkey)
	}
	if resp.TargetDaemon != "lab01" {
		t.Fatalf("target daemon not propagated: %q", resp.TargetDaemon)
	}
	if len(gs.Agents) != 1 || gs.Agents[0].Name != "laptop" {
		t.Fatalf("bridge not registered: %+v", gs.Agents)
	}
}

func TestEnrollBridgeLegacySingleTargetTokenDoesNotPanic(t *testing.T) {
	srv, tokens, gs := newTestEnrollServer(t)
	pub01 := testNoisePubB64(15)
	gs.Daemons = []state.DaemonEntry{{Name: "lab01", DeviceID: "d", NoisePub: pub01}}

	// Persist a legacy token JSON record that has Target set and Targets omitted.
	plain := "et_LEGACYSINGLETARGETTOKEN99"
	legacy := map[string]*Token{
		plain: {
			Token:     plain,
			Role:      "bridge",
			Name:      "legacy-bridge",
			Target:    "lab01",
			ExpiresAt: time.Now().Add(time.Hour),
		},
	}
	b, _ := json.Marshal(legacy)
	if err := os.WriteFile(tokens.path, b, 0o600); err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(EnrollRequest{Token: plain, DevicePubkeyB64: testNoisePubB64(16)})
	w := httptest.NewRecorder()
	srv.HandleEnroll(w, httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(body)))
	if w.Code != http.StatusOK {
		t.Fatalf("status %d body %s", w.Code, w.Body.String())
	}
	var resp EnrollResponse
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp.TargetDaemon != "lab01" || resp.DaemonPubkey != pub01 {
		t.Fatalf("unexpected legacy target response: %+v", resp)
	}
}

func TestEnrollBridgeMultiTarget(t *testing.T) {
	srv, tokens, gs := newTestEnrollServer(t)
	pub01 := testNoisePubB64(21)
	pub02 := testNoisePubB64(22)
	gs.Daemons = []state.DaemonEntry{
		{Name: "lab01", DeviceID: "d1", NoisePub: pub01},
		{Name: "lab02", DeviceID: "d2", NoisePub: pub02},
	}
	tok, _ := tokens.Issue(TokenRequest{Role: "bridge", Name: "laptop", Targets: []string{"lab01", "lab02"}, TTL: time.Hour})
	body, _ := json.Marshal(EnrollRequest{Token: tok.Token, DevicePubkeyB64: testNoisePubB64(23)})
	r := httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(body))
	w := httptest.NewRecorder()
	srv.HandleEnroll(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d body %s", w.Code, w.Body.String())
	}
	var resp EnrollResponse
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if len(resp.Targets) != 2 {
		t.Fatalf("want 2 targets, got %+v", resp.Targets)
	}
	byName := map[string]string{}
	for _, tg := range resp.Targets {
		byName[tg.Name] = tg.DaemonPubkey
	}
	if byName["lab01"] != pub01 || byName["lab02"] != pub02 {
		t.Fatalf("target pubkeys wrong: %+v", resp.Targets)
	}
	if resp.TargetDaemon != resp.Targets[0].Name || resp.DaemonPubkey != resp.Targets[0].DaemonPubkey {
		t.Fatalf("legacy fields not first target: %q/%q", resp.TargetDaemon, resp.DaemonPubkey)
	}
	if len(gs.Agents) != 1 || len(gs.Agents[0].AllowedDaemons) != 2 {
		t.Fatalf("bridge AllowedDaemons not multi: %+v", gs.Agents)
	}
}

func TestEnrollBridgeMultiTargetMissingOneIs409(t *testing.T) {
	srv, tokens, gs := newTestEnrollServer(t)
	gs.Daemons = []state.DaemonEntry{{Name: "lab01", DeviceID: "d1", NoisePub: testNoisePubB64(31)}}
	tok, _ := tokens.Issue(TokenRequest{Role: "bridge", Name: "laptop", Targets: []string{"lab01", "lab02"}, TTL: time.Hour})
	body, _ := json.Marshal(EnrollRequest{Token: tok.Token, DevicePubkeyB64: testNoisePubB64(32)})
	r := httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(body))
	w := httptest.NewRecorder()
	srv.HandleEnroll(w, r)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 when one target unenrolled, got %d: %s", w.Code, w.Body.String())
	}
}

func TestEnrollRejectsBadToken(t *testing.T) {
	srv, _, _ := newTestEnrollServer(t)
	body, _ := json.Marshal(EnrollRequest{Token: "et_bogus", DevicePubkeyB64: "AAA="})
	r := httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(body))
	w := httptest.NewRecorder()
	srv.HandleEnroll(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestEnrollRejectsGET(t *testing.T) {
	srv, _, _ := newTestEnrollServer(t)
	r := httptest.NewRequest("GET", "/v1/enroll", nil)
	w := httptest.NewRecorder()
	srv.HandleEnroll(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", w.Code)
	}
}

func TestEnrollRejectsBadJSON(t *testing.T) {
	srv, _, _ := newTestEnrollServer(t)
	r := httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader([]byte("not-json")))
	w := httptest.NewRecorder()
	srv.HandleEnroll(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestEnrollRejectsOversizedBody413(t *testing.T) {
	srv, _, _ := newTestEnrollServer(t)
	huge := `{"token":"et_x","device_pubkey_b64":"` + strings.Repeat("A", 70<<10) + `"}`
	r := httptest.NewRequest("POST", "/v1/enroll", strings.NewReader(huge))
	w := httptest.NewRecorder()
	srv.HandleEnroll(w, r)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >64KiB body, got %d: %s", w.Code, w.Body.String())
	}
}

func TestEnrollDaemonStrictAndAllowedBridgePubkeys(t *testing.T) {
	srv, tokens, _ := newTestEnrollServer(t)

	// Strict=true without AllowedBridgePubkeys must fail 400 so daemon never gets
	// an unbootable state.json.
	badTok, _ := tokens.Issue(TokenRequest{
		Role:   "daemon",
		Name:   "strict-empty",
		Policy: &DaemonPolicy{Strict: true},
		TTL:    time.Hour,
	})
	badBody, _ := json.Marshal(EnrollRequest{Token: badTok.Token, DevicePubkeyB64: testNoisePubB64(40)})
	wBad := httptest.NewRecorder()
	srv.HandleEnroll(wBad, httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(badBody)))
	if wBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for strict policy with empty allowlist, got %d", wBad.Code)
	}

	// Providing AllowedBridgePubkeys automatically upgrades daemon E2EMode to "required".
	bridgePub := testNoisePubB64(41)
	goodTok, _ := tokens.Issue(TokenRequest{
		Role:   "daemon",
		Name:   "strict-daemon",
		Policy: &DaemonPolicy{AllowedBridgePubkeys: []string{bridgePub}},
		TTL:    time.Hour,
	})
	goodBody, _ := json.Marshal(EnrollRequest{Token: goodTok.Token, DevicePubkeyB64: testNoisePubB64(42)})
	wGood := httptest.NewRecorder()
	srv.HandleEnroll(wGood, httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(goodBody)))
	if wGood.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", wGood.Code, wGood.Body.String())
	}
	var resp EnrollResponse
	_ = json.Unmarshal(wGood.Body.Bytes(), &resp)
	if resp.E2EMode != "required" {
		t.Fatalf("E2EMode = %q, want required when AllowedBridgePubkeys non-empty", resp.E2EMode)
	}
	if len(resp.AllowedBridgePubkeys) != 1 || resp.AllowedBridgePubkeys[0] != bridgePub {
		t.Fatalf("AllowedBridgePubkeys = %v, want [%s]", resp.AllowedBridgePubkeys, bridgePub)
	}
}

func TestEnrollDaemonUpsertAndRevokesReplacedSession(t *testing.T) {
	srv, tokens, gs := newTestEnrollServer(t)
	srv.Live = NewCredRegistry(&config.GatewayConfig{})
	srv.Sessions = NewSessionTable()

	pub1 := testNoisePubB64(51)
	pub2 := testNoisePubB64(52)

	// First enroll
	tok1, _ := tokens.Issue(TokenRequest{Role: "daemon", Name: "lab01", TTL: time.Hour})
	body1, _ := json.Marshal(EnrollRequest{Token: tok1.Token, DevicePubkeyB64: pub1})
	w1 := httptest.NewRecorder()
	srv.HandleEnroll(w1, httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(body1)))
	if w1.Code != http.StatusOK {
		t.Fatalf("first enroll: %d", w1.Code)
	}
	var resp1 EnrollResponse
	_ = json.Unmarshal(w1.Body.Bytes(), &resp1)

	oldConn := &fakeConn{}
	_, rel := srv.Sessions.Register(&Session{
		Role: "daemon", Name: "lab01", KeyHash: resp1.APIKeyHash, Conn: oldConn,
	})
	defer rel()

	// Re-enroll same name -> must update pubkey AND revoke live session using old hash (S-5).
	tok2, _ := tokens.Issue(TokenRequest{Role: "daemon", Name: "lab01", TTL: time.Hour})
	body2, _ := json.Marshal(EnrollRequest{Token: tok2.Token, DevicePubkeyB64: pub2})
	w2 := httptest.NewRecorder()
	srv.HandleEnroll(w2, httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(body2)))
	if w2.Code != http.StatusOK {
		t.Fatalf("second enroll: %d", w2.Code)
	}
	if len(gs.Daemons) != 1 {
		t.Fatalf("expected upsert (1 entry), got %d", len(gs.Daemons))
	}
	if gs.Daemons[0].NoisePub != pub2 {
		t.Fatalf("pubkey not updated: %q", gs.Daemons[0].NoisePub)
	}
	if !oldConn.IsClosed() {
		t.Fatal("expected old live session to be closed on re-enroll credential rotation")
	}
}

func TestEnrollDoesNotResurrectRevokedDeviceAndFailsOnCorruptState(t *testing.T) {
	srv, tokens, gs := newTestEnrollServer(t)

	// Enroll daemon lab01 + bridge ai-client-1.
	dtok, _ := tokens.Issue(TokenRequest{Role: "daemon", Name: "lab01", TTL: time.Hour})
	dbody, _ := json.Marshal(EnrollRequest{Token: dtok.Token, DevicePubkeyB64: testNoisePubB64(61)})
	dw := httptest.NewRecorder()
	srv.HandleEnroll(dw, httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(dbody)))
	if dw.Code != http.StatusOK {
		t.Fatalf("daemon enroll: %d", dw.Code)
	}

	btok1, _ := tokens.Issue(TokenRequest{Role: "bridge", Name: "ai-client-1", Target: "lab01", TTL: time.Hour})
	bbody1, _ := json.Marshal(EnrollRequest{Token: btok1.Token, DevicePubkeyB64: testNoisePubB64(62)})
	bw1 := httptest.NewRecorder()
	srv.HandleEnroll(bw1, httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(bbody1)))
	if bw1.Code != http.StatusOK {
		t.Fatalf("bridge 1 enroll: %d", bw1.Code)
	}

	// Simulate external `gateway-revoke --name ai-client-1` modifying StatePath on disk.
	err := state.UpdateGateway(srv.StatePath, func(prior *state.GatewayState) (*state.GatewayState, error) {
		prior.Agents = nil
		return prior, nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Enroll ai-client-2 BEFORE any SIGHUP: ai-client-1 MUST NOT resurrect!
	btok2, _ := tokens.Issue(TokenRequest{Role: "bridge", Name: "ai-client-2", Target: "lab01", TTL: time.Hour})
	bbody2, _ := json.Marshal(EnrollRequest{Token: btok2.Token, DevicePubkeyB64: testNoisePubB64(63)})
	bw2 := httptest.NewRecorder()
	srv.HandleEnroll(bw2, httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(bbody2)))
	if bw2.Code != http.StatusOK {
		t.Fatalf("bridge 2 enroll: %d %s", bw2.Code, bw2.Body.String())
	}

	persisted, err := state.LoadGateway(srv.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(persisted.Agents) != 1 || persisted.Agents[0].Name != "ai-client-2" {
		t.Fatalf("revoked device resurrected on disk: %+v", persisted.Agents)
	}
	if len(gs.Agents) != 1 || gs.Agents[0].Name != "ai-client-2" {
		t.Fatalf("revoked device resurrected in memory: %+v", gs.Agents)
	}

	// Corrupt state file on disk -> HandleEnroll must fail 500 without consuming token!
	if err := os.WriteFile(srv.StatePath, []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	btok3, _ := tokens.Issue(TokenRequest{Role: "bridge", Name: "ai-client-3", Target: "lab01", TTL: time.Hour})
	bbody3, _ := json.Marshal(EnrollRequest{Token: btok3.Token, DevicePubkeyB64: testNoisePubB64(64)})
	bw3 := httptest.NewRecorder()
	srv.HandleEnroll(bw3, httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(bbody3)))
	if bw3.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on corrupt state file, got %d", bw3.Code)
	}
	// Restore valid state file; btok3 must still be unconsumed!
	if err := state.SaveGateway(srv.StatePath, persisted); err != nil {
		t.Fatal(err)
	}
	bw4 := httptest.NewRecorder()
	srv.HandleEnroll(bw4, httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(bbody3)))
	if bw4.Code != http.StatusOK {
		t.Fatalf("expected token to remain valid after 500 state error, got %d: %s", bw4.Code, bw4.Body.String())
	}
}

func TestEnrollDaemonReturnsDefaultWorkingDir(t *testing.T) {
	srv, tokens, _ := newTestEnrollServer(t)
	tok, err := tokens.Issue(TokenRequest{
		Role:   "daemon",
		Name:   "d1",
		Policy: &DaemonPolicy{DefaultWorkingDir: "/srv/app"},
		TTL:    time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(EnrollRequest{Token: tok.Token, DevicePubkeyB64: testNoisePubB64(71)})
	r := httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(body))
	w := httptest.NewRecorder()
	srv.HandleEnroll(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status: %d body: %s", w.Code, w.Body.String())
	}
	var resp EnrollResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.DefaultWorkingDir != "/srv/app" {
		t.Fatalf("DefaultWorkingDir = %q, want /srv/app", resp.DefaultWorkingDir)
	}
}
