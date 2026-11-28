package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/audit"
	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/gateway"
	"github.com/pw0rld/agbridge/internal/pki"
	"github.com/pw0rld/agbridge/internal/state"
	"github.com/pw0rld/agbridge/internal/transport/testcerts"
)

func TestGatewayHealthzEndpoint(t *testing.T) {
	mux := newGatewayMux(nil)

	getRec := httptest.NewRecorder()
	mux.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /healthz status = %d, want 200", getRec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(getRec.Body.Bytes(), &body); err != nil || body["ok"] != true {
		t.Fatalf("GET /healthz body = %q, err = %v", getRec.Body.String(), err)
	}

	postRec := httptest.NewRecorder()
	mux.ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "/healthz", nil))
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /healthz status = %d, want 405", postRec.Code)
	}
}

func TestCertPinViaPKIHelper(t *testing.T) {
	ss, err := pki.GenerateSelfSigned(pki.Options{CommonName: "gw.test"})
	if err != nil {
		t.Fatal(err)
	}
	pin, err := pki.PinFromCertPEM(ss.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	if pin != ss.Pin {
		t.Fatalf("pin = %q, want %q", pin, ss.Pin)
	}
}

func TestGatewayListDevicesRootJSONAndRevokeSIGHUPNoResurrection(t *testing.T) {
	cfgPath := writeMinimalGatewayConfig(t)
	cfg, err := config.LoadGateway(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg, _ := testcerts.MustGenerate(t)
	aud, err := audit.Open(cfg.AuditPath)
	if err != nil {
		t.Fatal(err)
	}
	defer aud.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tokensPath := gatewayTokensPath(cfgPath)
	gwStatePath := gatewayStatePath(cfgPath)
	tokens, err := gateway.NewTokenStore(tokensPath)
	if err != nil {
		t.Fatal(err)
	}
	gwState := hydrateGatewayState(cfg, tokensPath)
	enrollSrv := &gateway.EnrollServer{
		Tokens:        tokens,
		State:         gwState,
		StatePath:     gwStatePath,
		GatewayURL:    cfg.PublicURL,
		CertPinSource: func() string { return "sha256:" + strings.Repeat("c", 64) },
	}
	inst, err := gateway.RunWithHandler(ctx, srvCfg, cfg, aud, newGatewayMux(enrollSrv))
	if err != nil {
		t.Fatal(err)
	}
	enrollSrv.Live = inst.Creds
	enrollSrv.Sessions = inst.Sessions

	// 1. Issue & enroll daemon lab01, bridge ai-client, and leave one unused token to inspect.
	dtok, _ := tokens.Issue(gateway.TokenRequest{Role: "daemon", Name: "lab01", TTL: time.Hour})
	dreq, _ := json.Marshal(gateway.EnrollRequest{Token: dtok.Token, DevicePubkeyB64: validCLITestPubkey(1)})
	dw := httptest.NewRecorder()
	enrollSrv.HandleEnroll(dw, httptest.NewRequest(http.MethodPost, "/v1/enroll", bytes.NewReader(dreq)))
	if dw.Code != http.StatusOK {
		t.Fatalf("daemon enroll: %d %s", dw.Code, dw.Body.String())
	}

	btok1, _ := tokens.Issue(gateway.TokenRequest{Role: "bridge", Name: "ai-client", Target: "lab01", TTL: time.Hour})
	breq1, _ := json.Marshal(gateway.EnrollRequest{Token: btok1.Token, DevicePubkeyB64: validCLITestPubkey(2)})
	bw1 := httptest.NewRecorder()
	enrollSrv.HandleEnroll(bw1, httptest.NewRequest(http.MethodPost, "/v1/enroll", bytes.NewReader(breq1)))
	if bw1.Code != http.StatusOK {
		t.Fatalf("bridge 1 enroll: %d %s", bw1.Code, bw1.Body.String())
	}

	pendingTok, _ := tokens.Issue(gateway.TokenRequest{Role: "bridge", Name: "ai-client-2", Target: "lab01", TTL: time.Hour})

	// 2. Run `agbridge --json gateway-list-devices --config ...` (root persistent --json).
	listOut, _, err := runIssueTokenCLI(t, "--json", "gateway-list-devices", "--config", cfgPath)
	if err != nil {
		t.Fatalf("gateway-list-devices --json: %v", err)
	}
	if strings.Contains(listOut, pendingTok.Token) {
		t.Fatalf("gateway-list-devices leaked plaintext token: %s", listOut)
	}
	var listed map[string]any
	if err := json.Unmarshal([]byte(listOut), &listed); err != nil {
		t.Fatalf("unmarshal list JSON: %v", err)
	}
	if listed["_schema"] != float64(1) {
		t.Fatalf("missing _schema=1: %+v", listed)
	}

	// 3. Revoke `ai-client` via CLI, run SIGHUP reload, then enroll `ai-client-2`.
	if _, _, err := runIssueTokenCLI(t, "gateway-revoke", "--config", cfgPath, "--name", "ai-client"); err != nil {
		t.Fatalf("gateway-revoke: %v", err)
	}
	if _, err := reloadGatewayOnSIGHUP(cfgPath, tokensPath, gwStatePath, inst, enrollSrv); err != nil {
		t.Fatalf("reloadGatewayOnSIGHUP: %v", err)
	}
	if _, ok := inst.Creds.LookupAgent("ai-client"); ok {
		t.Fatal("ai-client still present in CredRegistry after revoke + SIGHUP")
	}

	breq2, _ := json.Marshal(gateway.EnrollRequest{Token: pendingTok.Token, DevicePubkeyB64: validCLITestPubkey(3)})
	bw2 := httptest.NewRecorder()
	enrollSrv.HandleEnroll(bw2, httptest.NewRequest(http.MethodPost, "/v1/enroll", bytes.NewReader(breq2)))
	if bw2.Code != http.StatusOK {
		t.Fatalf("bridge 2 enroll: %d %s", bw2.Code, bw2.Body.String())
	}

	// Verify ai-client did NOT resurrect in gateway-state.json!
	finalState, err := state.LoadGateway(gwStatePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range finalState.Agents {
		if a.Name == "ai-client" {
			t.Fatalf("revoked device ai-client resurrected after subsequent enroll: %+v", finalState.Agents)
		}
	}
	if len(finalState.Agents) != 1 || finalState.Agents[0].Name != "ai-client-2" {
		t.Fatalf("unexpected final agents: %+v", finalState.Agents)
	}

	// 4. Corrupting gateway-state.json must cause SIGHUP reload to fail closed (not wipe live creds).
	if err := os.WriteFile(gwStatePath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := reloadGatewayOnSIGHUP(cfgPath, tokensPath, gwStatePath, inst, enrollSrv); err == nil {
		t.Fatal("expected error from reloadGatewayOnSIGHUP when gateway-state.json is corrupt")
	}
	if _, ok := inst.Creds.LookupAgent("ai-client-2"); !ok {
		t.Fatal("corrupt SIGHUP wiped live CredRegistry entry ai-client-2")
	}
	// Restore clean file so temp dir cleanup is tidy.
	_ = os.WriteFile(filepath.Join(filepath.Dir(gwStatePath), "done"), []byte("ok"), 0o600)
}
