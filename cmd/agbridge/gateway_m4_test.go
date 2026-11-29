package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/audit"
	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/errcode"
	"github.com/pw0rld/agbridge/internal/gateway"
	"github.com/pw0rld/agbridge/internal/handshake"
	"github.com/pw0rld/agbridge/internal/pki"
	"github.com/pw0rld/agbridge/internal/proto"
	"github.com/pw0rld/agbridge/internal/state"
	"github.com/pw0rld/agbridge/internal/transport"
	"github.com/pw0rld/agbridge/internal/transport/testcerts"
	"github.com/pw0rld/agbridge/internal/transport/wss"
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

func TestGatewayAutoReloadRevokesLiveSessionWithoutSIGHUPAndPreservesEnroll(t *testing.T) {
	if gatewayStatePollInterval != 500*time.Millisecond {
		t.Fatalf("default gatewayStatePollInterval = %v, want 500ms", gatewayStatePollInterval)
	}
	oldPoll := gatewayStatePollInterval
	gatewayStatePollInterval = 50 * time.Millisecond
	t.Cleanup(func() { gatewayStatePollInterval = oldPoll })

	cfgPath := writeMinimalGatewayConfig(t)
	cfgFP, err := statFileFingerprint(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadGateway(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg, cliCfg := testcerts.MustGenerate(t)
	aud, err := audit.Open(cfg.AuditPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	tokensPath := gatewayTokensPath(cfgPath)
	gwStatePath := gatewayStatePath(cfgPath)
	tokens, err := gateway.NewTokenStore(tokensPath)
	if err != nil {
		t.Fatal(err)
	}
	gwState := hydrateGatewayState(cfg, tokensPath)
	prior, stateFP, err := loadGatewayStateAndFingerprintLocked(gwStatePath)
	if err != nil {
		t.Fatal(err)
	}
	if prior != nil {
		mergeGatewayState(gwState, prior, cfg)
	}
	enrollSrv := &gateway.EnrollServer{
		Tokens:        tokens,
		State:         gwState,
		StatePath:     gwStatePath,
		GatewayURL:    cfg.PublicURL,
		CertPinSource: func() string { return "sha256:" + strings.Repeat("d", 64) },
	}
	inst, err := gateway.RunWithHandler(ctx, srvCfg, cfg, aud, newGatewayMux(enrollSrv))
	if err != nil {
		t.Fatal(err)
	}
	enrollSrv.Live = inst.Creds
	enrollSrv.Sessions = inst.Sessions

	initialFP := gatewayFilesFingerprint{cfg: cfgFP, state: stateFP}
	_, waitReload := startGatewayReloadLoops(ctx, cfgPath, tokensPath, gwStatePath, inst, enrollSrv, initialFP)
	t.Cleanup(func() {
		cancel()
		waitReload()
		_ = inst.Close()
		drainCtx, drainCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer drainCancel()
		_ = inst.Wait(drainCtx)
	})

	httpsClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: cliCfg},
		Timeout:   2 * time.Second,
	}
	enrollURL := (&url.URL{Scheme: "https", Host: inst.Addr.String(), Path: "/v1/enroll"}).String()
	wssURL := (&url.URL{Scheme: "wss", Host: inst.Addr.String(), Path: "/"}).String()

	postEnroll := func(tok, pub string) gateway.EnrollResponse {
		t.Helper()
		raw, err := json.Marshal(gateway.EnrollRequest{Token: tok, DevicePubkeyB64: pub})
		if err != nil {
			t.Fatal(err)
		}
		httpResp, err := httpsClient.Post(enrollURL, "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("POST /v1/enroll: %v", err)
		}
		defer httpResp.Body.Close()
		if httpResp.StatusCode != http.StatusOK {
			var errBuf bytes.Buffer
			_, _ = errBuf.ReadFrom(httpResp.Body)
			t.Fatalf("POST /v1/enroll status = %d, body = %s", httpResp.StatusCode, errBuf.String())
		}
		var out gateway.EnrollResponse
		if err := json.NewDecoder(httpResp.Body).Decode(&out); err != nil {
			t.Fatalf("decode EnrollResponse: %v", err)
		}
		return out
	}

	sendWSSHello := func(c *wss.Conn, h handshake.Hello) proto.Frame {
		t.Helper()
		payload, err := h.Encode()
		if err != nil {
			t.Fatal(err)
		}
		ioCtx, ioCancel := context.WithTimeout(ctx, 2*time.Second)
		defer ioCancel()
		if err := c.Send(ioCtx, proto.Frame{Type: proto.FrameTypeHello, Payload: payload}); err != nil {
			t.Fatalf("send hello (%s): %v", h.Name, err)
		}
		ack, err := c.Recv(ioCtx)
		if err != nil {
			t.Fatalf("recv hello ack (%s): %v", h.Name, err)
		}
		return ack
	}

	// 1. Enroll daemon lab01 and bridge ai-client over HTTPS /v1/enroll.
	daemonPub := validCLITestPubkey(11)
	dtok, err := tokens.Issue(gateway.TokenRequest{Role: "daemon", Name: "lab01", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	daemonEnroll := postEnroll(dtok.Token, daemonPub)

	btok1, err := tokens.Issue(gateway.TokenRequest{Role: "bridge", Name: "ai-client", Target: "lab01", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	bridge1Enroll := postEnroll(btok1.Token, validCLITestPubkey(12))

	// 2. Establish live WSS sessions for both lab01 and ai-client.
	daemonConn, err := wss.Dial(ctx, wssURL, transport.Credentials{}, cliCfg)
	if err != nil {
		t.Fatalf("dial daemon: %v", err)
	}
	defer daemonConn.Close()
	if ack := sendWSSHello(daemonConn, handshake.Hello{
		Role: "daemon", Name: "lab01", Secret: daemonEnroll.APIKey, SessionLifecycle: true,
	}); ack.Type != proto.FrameTypeHelloAck {
		t.Fatalf("daemon hello ack: %+v", ack)
	}

	bridge1Conn, err := wss.Dial(ctx, wssURL, transport.Credentials{}, cliCfg)
	if err != nil {
		t.Fatalf("dial bridge 1: %v", err)
	}
	defer bridge1Conn.Close()
	if ack := sendWSSHello(bridge1Conn, handshake.Hello{
		Role: "bridge", Name: "ai-client", Secret: bridge1Enroll.APIKey, TargetDaemon: "lab01",
	}); ack.Type != proto.FrameTypeHelloAck {
		t.Fatalf("bridge 1 hello ack: %+v", ack)
	}
	startCtx, startCancel := context.WithTimeout(ctx, 2*time.Second)
	startFrame, err := daemonConn.Recv(startCtx)
	startCancel()
	if err != nil || startFrame.Type != proto.FrameTypeSessionStart {
		t.Fatalf("expected SessionStart on daemon, got %+v, err=%v", startFrame, err)
	}
	if got := inst.Sessions.Count(); got != 2 {
		t.Fatalf("active sessions before revoke = %d, want 2", got)
	}

	// Let at least one watcher tick observe the post-enroll gateway-state.json
	// and verify live sessions remain undisturbed when nothing was revoked.
	time.Sleep(2 * gatewayStatePollInterval)
	if got := inst.Sessions.Count(); got != 2 {
		t.Fatalf("active sessions after benign watcher tick = %d, want 2", got)
	}

	// 3. Run `agbridge gateway-revoke` WITHOUT sending SIGHUP or calling any reload helper.
	t0 := time.Now()
	revokeOut, _, err := runIssueTokenCLI(t, "gateway-revoke", "--config", cfgPath, "--name", "ai-client")
	if err != nil {
		t.Fatalf("gateway-revoke: %v", err)
	}
	if !strings.Contains(revokeOut, "auto-reloads gateway-state.json") {
		t.Fatalf("expected auto-reload note in gateway-revoke output, got: %q", revokeOut)
	}

	// Active bridge1Conn must be dropped automatically within < 1.5s.
	dropCtx, dropCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	_, recvErr := bridge1Conn.Recv(dropCtx)
	dropCancel()
	if recvErr == nil {
		t.Fatal("expected revoked bridge session to be closed automatically without SIGHUP")
	}

	// Complete SessionEnd handshake on lab01 so its lease frees cleanly while lab01 stays connected.
	endCtx, endCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	endFrame, err := daemonConn.Recv(endCtx)
	if err != nil || endFrame.Type != proto.FrameTypeSessionEnd {
		endCancel()
		t.Fatalf("expected SessionEnd on daemon after bridge drop, got %+v, err=%v", endFrame, err)
	}
	if err := daemonConn.Send(endCtx, proto.Frame{Type: proto.FrameTypeSessionEndAck, ReqID: endFrame.ReqID}); err != nil {
		endCancel()
		t.Fatalf("send SessionEndAck: %v", err)
	}
	endCancel()

	// Subsequent auth with revoked ai-client credential must be rejected with auth_failed, all within < 1.5s.
	revokedConn, err := wss.Dial(ctx, wssURL, transport.Credentials{}, cliCfg)
	if err != nil {
		t.Fatalf("dial revoked bridge: %v", err)
	}
	defer revokedConn.Close()
	rej := sendWSSHello(revokedConn, handshake.Hello{
		Role: "bridge", Name: "ai-client", Secret: bridge1Enroll.APIKey, TargetDaemon: "lab01",
	})
	code, _ := errcode.DecodeFramePayload(rej.Payload)
	if rej.Type != proto.FrameTypeError || code != "auth_failed" {
		t.Fatalf("expected auth_failed for revoked bridge, got type=%v code=%q", rej.Type, code)
	}
	if elapsed := time.Since(t0); elapsed >= 1500*time.Millisecond {
		t.Fatalf("auto-reload revoke + auth_failed took %v, want < 1.5s", elapsed)
	}
	if got := inst.Sessions.Count(); got != 1 {
		t.Fatalf("expected daemon session to remain active (count=1), got %d", got)
	}

	// 4. Verify new /v1/enroll registrations still succeed, connect cleanly, and do not resurrect ai-client.
	btok2, err := tokens.Issue(gateway.TokenRequest{Role: "bridge", Name: "ai-client-2", Target: "lab01", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	bridge2Enroll := postEnroll(btok2.Token, validCLITestPubkey(13))
	if bridge2Enroll.DaemonPubkey != daemonPub {
		t.Fatalf("bridge 2 DaemonPubkey = %q, want %q", bridge2Enroll.DaemonPubkey, daemonPub)
	}

	bridge2Conn, err := wss.Dial(ctx, wssURL, transport.Credentials{}, cliCfg)
	if err != nil {
		t.Fatalf("dial bridge 2: %v", err)
	}
	defer bridge2Conn.Close()
	if ack := sendWSSHello(bridge2Conn, handshake.Hello{
		Role: "bridge", Name: "ai-client-2", Secret: bridge2Enroll.APIKey, TargetDaemon: "lab01",
	}); ack.Type != proto.FrameTypeHelloAck {
		t.Fatalf("bridge 2 hello ack: %+v", ack)
	}
	start2Ctx, start2Cancel := context.WithTimeout(ctx, 2*time.Second)
	start2Frame, err := daemonConn.Recv(start2Ctx)
	start2Cancel()
	if err != nil || start2Frame.Type != proto.FrameTypeSessionStart {
		t.Fatalf("expected SessionStart for bridge 2, got %+v, err=%v", start2Frame, err)
	}

	// Ensure subsequent watcher ticks do not clobber ai-client-2 or resurrect ai-client.
	time.Sleep(2 * gatewayStatePollInterval)
	if got := inst.Sessions.Count(); got != 2 {
		t.Fatalf("expected daemon + ai-client-2 active (count=2), got %d", got)
	}
	if _, ok := inst.Creds.LookupAgent("ai-client"); ok {
		t.Fatal("revoked ai-client resurrected in CredRegistry")
	}
	if _, ok := inst.Creds.LookupAgent("ai-client-2"); !ok {
		t.Fatal("ai-client-2 missing from CredRegistry after watcher tick")
	}
	finalState, err := state.LoadGateway(gwStatePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(finalState.Agents) != 1 || finalState.Agents[0].Name != "ai-client-2" {
		t.Fatalf("unexpected persisted agents: %+v", finalState.Agents)
	}
}

func TestGatewayReloaderCorruptDedupeAndConcurrentSIGHUPSerialization(t *testing.T) {
	cfgPath := writeMinimalGatewayConfig(t)
	cfgFP, err := statFileFingerprint(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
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
		CertPinSource: func() string { return "sha256:" + strings.Repeat("e", 64) },
	}
	inst, err := gateway.RunWithHandler(ctx, srvCfg, cfg, aud, newGatewayMux(enrollSrv))
	if err != nil {
		t.Fatal(err)
	}
	enrollSrv.Live = inst.Creds
	enrollSrv.Sessions = inst.Sessions

	dtok, _ := tokens.Issue(gateway.TokenRequest{Role: "daemon", Name: "lab01", TTL: time.Hour})
	dreq, _ := json.Marshal(gateway.EnrollRequest{Token: dtok.Token, DevicePubkeyB64: validCLITestPubkey(21)})
	dw := httptest.NewRecorder()
	enrollSrv.HandleEnroll(dw, httptest.NewRequest(http.MethodPost, "/v1/enroll", bytes.NewReader(dreq)))
	if dw.Code != http.StatusOK {
		t.Fatalf("daemon enroll: %d", dw.Code)
	}

	_, stateFP, err := loadGatewayStateAndFingerprintLocked(gwStatePath)
	if err != nil {
		t.Fatal(err)
	}
	reloader := newGatewayReloader(cfgPath, tokensPath, gwStatePath, inst, enrollSrv, gatewayFilesFingerprint{
		cfg:   cfgFP,
		state: stateFP,
	})

	// Unchanged files -> pollOnce is a no-op.
	if reloaded, _, err := reloader.pollOnce(); err != nil || reloaded {
		t.Fatalf("unchanged pollOnce: reloaded=%v err=%v", reloaded, err)
	}

	// Corrupt gateway-state.json -> first poll fails closed; second poll skips unchanged corrupt file.
	validBytes, err := os.ReadFile(gwStatePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(gwStatePath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if reloaded, _, err := reloader.pollOnce(); err == nil || !reloaded {
		t.Fatalf("expected error on first corrupt pollOnce, got reloaded=%v err=%v", reloaded, err)
	}
	if _, ok := inst.Creds.LookupDaemon("lab01"); !ok {
		t.Fatal("corrupt pollOnce wiped live CredRegistry entry")
	}
	if reloaded, _, err := reloader.pollOnce(); err != nil || reloaded {
		t.Fatalf("expected duplicate corrupt fingerprint to be skipped, got reloaded=%v err=%v", reloaded, err)
	}

	// Restore valid gateway-state.json -> recovers cleanly.
	if err := os.WriteFile(gwStatePath, validBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := reloader.pollOnce(); err != nil {
		t.Fatalf("recovery pollOnce failed: %v", err)
	}

	// Updating gateway.yaml (cfgPath) on disk is also detected and hot-reloaded without SIGHUP.
	origCfgBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	extraYAML := string(origCfgBytes) + "daemons:\n  - name: static-lab\n    token_hash: sha256:" + strings.Repeat("a", 64) + "\n"
	if err := os.WriteFile(cfgPath, []byte(extraYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if reloaded, _, err := reloader.pollOnce(); err != nil || !reloaded {
		t.Fatalf("expected cfgPath update to reload, got reloaded=%v err=%v", reloaded, err)
	}
	if _, ok := inst.Creds.LookupDaemon("static-lab"); !ok {
		t.Fatal("static-lab from updated gateway.yaml missing in CredRegistry")
	}

	// Hammer reloadOnSIGHUP, pollOnce, and HandleEnroll concurrently to verify serialization under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		seed := byte(30 + i)
		name := "bridge-conc-" + string(rune('a'+i))
		btok, err := tokens.Issue(gateway.TokenRequest{Role: "bridge", Name: name, Target: "lab01", TTL: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(3)
		go func(tok string, s byte) {
			defer wg.Done()
			req, _ := json.Marshal(gateway.EnrollRequest{Token: tok, DevicePubkeyB64: validCLITestPubkey(s)})
			w := httptest.NewRecorder()
			enrollSrv.HandleEnroll(w, httptest.NewRequest(http.MethodPost, "/v1/enroll", bytes.NewReader(req)))
			if w.Code != http.StatusOK {
				t.Errorf("concurrent enroll %s: %d %s", name, w.Code, w.Body.String())
			}
		}(btok.Token, seed)
		go func() {
			defer wg.Done()
			if _, _, err := reloader.pollOnce(); err != nil {
				t.Errorf("concurrent pollOnce: %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := reloader.reloadOnSIGHUP(); err != nil {
				t.Errorf("concurrent reloadOnSIGHUP: %v", err)
			}
		}()
	}
	wg.Wait()

	for i := 0; i < 8; i++ {
		name := "bridge-conc-" + string(rune('a'+i))
		if _, ok := inst.Creds.LookupAgent(name); !ok {
			t.Fatalf("concurrently enrolled %s lost from CredRegistry!", name)
		}
	}
}
