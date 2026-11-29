package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pw0rld/agbridge/internal/auth"
	"github.com/pw0rld/agbridge/internal/e2e"
	"github.com/pw0rld/agbridge/internal/gateway"
	"github.com/pw0rld/agbridge/internal/pki"
	"github.com/pw0rld/agbridge/internal/state"
)

func execRootArgs(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	prev := g
	defer func() { g = prev }()
	g = globalFlags{timeout: defaultCLITimeout}

	root := newRootCmd()
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs(args)
	err := executeRoot(root)
	return stdout.String(), stderr.String(), err
}

// TestEnrollMITMCertSwapBlockedBeforeTokenSent verifies S-1: if an attacker
// lets Stage 3/5 (/healthz) see the genuine gateway certificate and swaps to a
// forged certificate on Stage 6 (POST /v1/enroll), AttachCertPin aborts the TLS
// handshake BEFORE the HTTP POST handler runs or the secret token leaves the client.
func TestEnrollMITMCertSwapBlockedBeforeTokenSent(t *testing.T) {
	legitPKI, err := pki.GenerateSelfSigned(pki.Options{CommonName: "gw-legit"})
	if err != nil {
		t.Fatal(err)
	}
	legitCert, err := tls.X509KeyPair(legitPKI.CertPEM, legitPKI.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}

	mitmPKI, err := pki.GenerateSelfSigned(pki.Options{CommonName: "gw-mitm"})
	if err != nil {
		t.Fatal(err)
	}
	mitmCert, err := tls.X509KeyPair(mitmPKI.CertPEM, mitmPKI.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}

	var handshakeCount atomic.Int32
	var tokenLeaked atomic.Bool

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", handleGatewayHealthz)
	mux.HandleFunc("/v1/enroll", func(w http.ResponseWriter, r *http.Request) {
		tokenLeaked.Store(true)
		http.Error(w, "should never reach HTTP handler", http.StatusTeapot)
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if handshakeCount.Add(1) == 1 {
				return &legitCert, nil
			}
			return &mitmCert, nil
		},
	}
	srv := &http.Server{Handler: mux}
	defer srv.Close()
	go func() { _ = srv.Serve(tls.NewListener(ln, tlsCfg)) }()

	gwURL := "wss://" + ln.Addr().String() + "/"
	stateDir := filepath.Join(t.TempDir(), "state")

	stdout, stderr, err := execRootArgs(t,
		"--json", "--state-dir", stateDir,
		"enroll", "--gateway", gwURL, "--token", "et_super_secret_token",
	)
	if err == nil {
		t.Fatalf("expected enroll to fail on MITM cert swap; stdout=%s", stdout)
	}
	if tokenLeaked.Load() {
		t.Fatal("CRITICAL S-1 regression: POST /v1/enroll HTTP body reached MITM server before cert pin verification!")
	}
	// U-4: failure in enroll --json must NOT emit duplicate JSON to stderr!
	if stderr != "" {
		t.Fatalf("expected empty stderr on enroll --json failure (no duplicate JSON), got: %q", stderr)
	}
	var outcome map[string]any
	if err := json.Unmarshal([]byte(stdout), &outcome); err != nil {
		t.Fatalf("stdout must be a single valid JSON object: %v (%q)", err, stdout)
	}
	if outcome["_schema"] != float64(1) || outcome["ok"] != false || outcome["stage"] != "token_exchange" {
		t.Fatalf("unexpected outcome: %+v", outcome)
	}
}

// TestEnrollAndDoctorZeroTLSEOFAndIPv6BasePath verifies F-5, F-6, U-4, and U-8:
//   - IPv6 URL `wss://[::1]:<port>/sub/prefix/` works for both enroll and doctor
//   - Base path `/sub/prefix` is preserved on `/healthz` and `/v1/enroll`
//   - Zero `http: TLS handshake error ...: EOF` lines appear in the server ErrorLog
//   - `doctor --json` (both prefix and suffix) writes `_schema: 1, ok: true, role, gateway, tls_mode, steps` to stdout
func TestEnrollAndDoctorZeroTLSEOFAndIPv6BasePath(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable in test environment: %v", err)
	}
	defer ln.Close()

	certGen, err := pki.GenerateSelfSigned(pki.Options{CommonName: "ipv6-gw"})
	if err != nil {
		t.Fatal(err)
	}
	tlsPair, err := tls.X509KeyPair(certGen.CertPEM, certGen.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	daemonKey, err := e2e.GenerateStatic()
	if err != nil {
		t.Fatal(err)
	}

	var logMu sync.Mutex
	var srvLogs bytes.Buffer
	safeWriter := syncWriter{mu: &logMu, buf: &srvLogs}

	var hitHealthz, hitEnroll atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/sub/prefix/healthz", func(w http.ResponseWriter, r *http.Request) {
		hitHealthz.Store(true)
		handleGatewayHealthz(w, r)
	})
	mux.HandleFunc("/sub/prefix/v1/enroll", func(w http.ResponseWriter, r *http.Request) {
		hitEnroll.Store(true)
		_ = json.NewEncoder(w).Encode(gateway.EnrollResponse{
			DeviceID:     "dev-ipv6",
			Name:         "bridge-ipv6",
			APIKey:       "secret-api-key-123456",
			CertPin:      certGen.Pin,
			TargetDaemon: "lab01",
			DaemonPubkey: daemonKey.PubBase64(),
			E2EMode:      "required",
		})
	})

	srv := &http.Server{
		Handler:  mux,
		ErrorLog: log.New(safeWriter, "", 0),
	}
	defer srv.Close()
	go func() {
		_ = srv.Serve(tls.NewListener(ln, &tls.Config{
			Certificates: []tls.Certificate{tlsPair},
			MinVersion:   tls.VersionTLS13,
		}))
	}()

	gwURL := "wss://" + ln.Addr().String() + "/sub/prefix/"
	stateDir := filepath.Join(t.TempDir(), "ipv6-state")

	// 1. Enroll with prefix --state-dir and --json
	enrollOut, enrollErr, err := execRootArgs(t,
		"--state-dir", stateDir, "--json",
		"enroll", "--gateway", gwURL, "--token", "et_valid",
	)
	if err != nil {
		t.Fatalf("IPv6 enroll failed: %v\nstdout=%s\nstderr=%s", err, enrollOut, enrollErr)
	}
	if !hitHealthz.Load() || !hitEnroll.Load() {
		t.Fatalf("expected base path /sub/prefix preserved (healthz=%v enroll=%v)", hitHealthz.Load(), hitEnroll.Load())
	}
	var enrollParsed map[string]any
	if err := json.Unmarshal([]byte(enrollOut), &enrollParsed); err != nil {
		t.Fatalf("unmarshal enroll JSON: %v (%q)", err, enrollOut)
	}
	if enrollParsed["_schema"] != float64(1) || enrollParsed["ok"] != true {
		t.Fatalf("unexpected enroll JSON: %+v", enrollParsed)
	}

	// 2. Doctor with --json (prefix --state-dir + --json)
	docOut, docErr, err := execRootArgs(t, "--state-dir", stateDir, "--json", "doctor")
	if err != nil {
		t.Fatalf("doctor --json failed: %v\nstdout=%s\nstderr=%s", err, docOut, docErr)
	}
	if docErr != "" {
		t.Fatalf("doctor --json wrote unexpected text to stderr: %q", docErr)
	}
	var docParsed map[string]any
	if err := json.Unmarshal([]byte(docOut), &docParsed); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v (%q)", err, docOut)
	}
	if docParsed["_schema"] != float64(1) || docParsed["ok"] != true || docParsed["role"] != "bridge" || docParsed["gateway"] != gwURL || docParsed["tls_mode"] != "pin" {
		t.Fatalf("unexpected doctor JSON: %+v", docParsed)
	}
	steps, ok := docParsed["steps"].([]any)
	if !ok || len(steps) != 5 {
		t.Fatalf("expected 5 doctor steps, got %T (%v)", docParsed["steps"], docParsed["steps"])
	}

	// 3. Assert ZERO TLS handshake EOF errors logged by the gateway!
	logMu.Lock()
	logged := srvLogs.String()
	logMu.Unlock()
	if strings.Contains(logged, "TLS handshake error") || strings.Contains(logged, "EOF") {
		t.Fatalf("gateway logged spurious TLS handshake EOF noise:\n%s", logged)
	}
}

type syncWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

// TestEnrollEmptyHostErrorAndTimeoutHonored verifies U-7 (clear missing host
// message, not `<nil>`) and U-4 (`--timeout` honored in enroll and doctor).
func TestEnrollEmptyHostErrorAndTimeoutHonored(t *testing.T) {
	_, stderr, err := execRootArgs(t, "enroll", "--gateway", "wss:///only-path", "--token", "et_x")
	if err == nil {
		t.Fatal("expected error for URL missing host")
	}
	if strings.Contains(stderr, "<nil>") || !strings.Contains(stderr, "missing gateway host in URL") {
		t.Fatalf("expected clear 'missing gateway host in URL' without <nil>, got: %s", stderr)
	}

	// Start a TCP listener that accepts connections and stalls forever without TLS reply.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				<-done
				_ = conn.Close()
			}(c)
		}
	}()

	stalledURL := "wss://" + ln.Addr().String() + "/"
	start := time.Now()
	_, _, err = execRootArgs(t, "--timeout", "100ms", "enroll", "--gateway", stalledURL, "--token", "et_x")
	if err == nil {
		t.Fatal("expected timeout error on stalled enroll")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("enroll ignored --timeout 100ms (took %v)", elapsed)
	}

	// Also verify doctor honors --timeout 100ms!
	dir := t.TempDir()
	_ = state.SaveBridge(filepath.Join(dir, "state.json"), &state.BridgeState{
		Version:   state.CurrentVersion,
		AgentName: "alice",
		APIKey:    "secret",
		Gateway:   state.GatewayRef{URL: stalledURL, CertPin: "sha256:" + strings.Repeat("a", 64)},
		E2EMode:   "disabled",
	})
	startDoc := time.Now()
	docOut, docErr, err := execRootArgs(t, "--state-dir", dir, "--timeout", "100ms", "--json", "doctor")
	if err == nil {
		t.Fatal("expected timeout error on stalled doctor")
	}
	if elapsed := time.Since(startDoc); elapsed > 2*time.Second {
		t.Fatalf("doctor ignored --timeout 100ms (took %v)", elapsed)
	}
	if docErr != "" {
		t.Fatalf("doctor --json failure emitted duplicate stderr: %q", docErr)
	}
	var docFail map[string]any
	if err := json.Unmarshal([]byte(docOut), &docFail); err != nil || docFail["ok"] != false || docFail["_schema"] != float64(1) {
		t.Fatalf("unexpected doctor --json failure output: %q (%v)", docOut, err)
	}
}

// TestConfigShowDaemonStateAndAllowBridgeAndLogout verifies U-3, U-4, U-5, and U-6:
//   - `config show` on DaemonState prints full daemon config with redacted api_key
//   - `config allow-bridge` validates 32-byte X25519 pubkey, deduplicates, and `--strict` upgrades e2e_mode="required"
//   - `logout` deletes `state.json`, `state.json.lock`, and key files, and cites `agbridge gateway-revoke`
func TestConfigShowDaemonStateAndAllowBridgeAndLogout(t *testing.T) {
	dir := t.TempDir()
	noiseKeyPath := filepath.Join(dir, "daemon_noise.key")
	sk, err := e2e.GenerateStatic()
	if err != nil {
		t.Fatal(err)
	}
	if err := sk.Save(noiseKeyPath); err != nil {
		t.Fatal(err)
	}

	secretAPIKey := "daemon_secret_token_abcdef123456"
	ds := &state.DaemonState{
		Version:              state.CurrentVersion,
		DeviceID:             "dev_daemon_01",
		DaemonName:           "gpu-box-01",
		APIKey:               secretAPIKey,
		Gateway:              state.GatewayRef{URL: "wss://gw.example.com/", CertPin: "sha256:" + strings.Repeat("b", 64)},
		NoiseStaticKeyPath:   noiseKeyPath,
		E2EMode:              "optional",
		ExecEnabled:          true,
		EnvAllowlist:         []string{"PATH", "CUDA_VISIBLE_DEVICES"},
		ForbiddenPorts:       []int{22, 5432},
		AllowedBridgePubkeys: nil,
		DefaultWorkingDir:    "/workspace",
		EnrolledAt:           time.Now().UTC().Truncate(time.Second),
	}
	if err := state.SaveDaemon(filepath.Join(dir, "state.json"), ds); err != nil {
		t.Fatal(err)
	}

	// 1. Human `config show` with prefix `--state-dir`
	hOut, _, err := execRootArgs(t, "--state-dir", dir, "config", "show")
	if err != nil {
		t.Fatalf("config show (human): %v", err)
	}
	if strings.Contains(hOut, secretAPIKey) {
		t.Fatalf("config show leaked unredacted api_key:\n%s", hOut)
	}
	for _, want := range []string{
		"role:                   daemon",
		"gpu-box-01",
		"dev_daemon_01",
		"/workspace",
		"CUDA_VISIBLE_DEVICES",
		noiseKeyPath,
	} {
		if !strings.Contains(hOut, want) {
			t.Errorf("human config show missing %q:\n%s", want, hOut)
		}
	}

	// 2. JSON `config show` with prefix `--json` and `--state-dir`
	jOut, _, err := execRootArgs(t, "--json", "--state-dir", dir, "config", "show")
	if err != nil {
		t.Fatalf("config show --json: %v", err)
	}
	if strings.Contains(jOut, secretAPIKey) {
		t.Fatalf("config show --json leaked unredacted api_key: %s", jOut)
	}
	var cfgJSON map[string]any
	if err := json.Unmarshal([]byte(jOut), &cfgJSON); err != nil {
		t.Fatal(err)
	}
	if cfgJSON["_schema"] != float64(1) || cfgJSON["role"] != "daemon" || cfgJSON["daemon_name"] != "gpu-box-01" || cfgJSON["exec_enabled"] != true {
		t.Fatalf("unexpected daemon config show JSON: %+v", cfgJSON)
	}

	// 3. `config allow-bridge` rejects invalid pubkeys, deduplicates valid pubkey, and upgrades e2e_mode with --strict (U-6)
	if _, _, err := execRootArgs(t, "--state-dir", dir, "config", "allow-bridge", "not-a-valid-pubkey"); err == nil {
		t.Fatal("expected error for invalid base64 X25519 pubkey")
	}

	bridgeKey, _ := e2e.GenerateStatic()
	pubB64 := bridgeKey.PubBase64()

	abOut1, _, err := execRootArgs(t, "--state-dir", dir, "--json", "config", "allow-bridge", pubB64)
	if err != nil {
		t.Fatalf("config allow-bridge 1: %v", err)
	}
	var ab1 map[string]any
	_ = json.Unmarshal([]byte(abOut1), &ab1)
	if ab1["_schema"] != float64(1) || ab1["added"] != true || ab1["e2e_mode"] != "optional" {
		t.Fatalf("unexpected allow-bridge 1 output: %+v", ab1)
	}

	// Second call with same pubkey + --strict deduplicates and upgrades e2e_mode to "required"
	abOut2, _, err := execRootArgs(t, "--state-dir", dir, "--json", "config", "allow-bridge", "--strict", pubB64)
	if err != nil {
		t.Fatalf("config allow-bridge 2 --strict: %v", err)
	}
	var ab2 map[string]any
	_ = json.Unmarshal([]byte(abOut2), &ab2)
	if ab2["added"] != false || ab2["e2e_mode"] != "required" {
		t.Fatalf("unexpected allow-bridge 2 output: %+v", ab2)
	}
	reloaded, err := state.LoadDaemon(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.E2EMode != "required" || len(reloaded.AllowedBridgePubkeys) != 1 || reloaded.AllowedBridgePubkeys[0] != pubB64 {
		t.Fatalf("reloaded DaemonState = %+v", reloaded)
	}

	// 4. `logout` removes state.json, state.json.lock, and key files, and cites `agbridge gateway-revoke` (U-5 + U-4)
	if _, err := os.Stat(filepath.Join(dir, "state.json.lock")); err != nil {
		t.Fatalf("expected state.json.lock present before logout: %v", err)
	}
	_, logoutStderr, err := execRootArgs(t, "--state-dir", dir, "logout")
	if err != nil {
		t.Fatalf("logout: %v", err)
	}
	if !strings.Contains(logoutStderr, "agbridge gateway-revoke") || strings.Contains(logoutStderr, "agbridge gateway revoke") {
		t.Fatalf("logout hint wrong: %q", logoutStderr)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("logout left residual files in stateDir: %v", entries)
	}

	// Also verify `agbridge --json logout` emits _schema: 1 on stdout!
	_ = state.SaveBridge(filepath.Join(dir, "state.json"), &state.BridgeState{
		Version: state.CurrentVersion, AgentName: "alice", APIKey: "k",
	})
	logoutJSONOut, _, err := execRootArgs(t, "--json", "--state-dir", dir, "logout")
	if err != nil {
		t.Fatalf("logout --json: %v", err)
	}
	var logoutJSON map[string]any
	if err := json.Unmarshal([]byte(logoutJSONOut), &logoutJSON); err != nil || logoutJSON["_schema"] != float64(1) {
		t.Fatalf("unexpected logout --json: %q (%v)", logoutJSONOut, err)
	}
}

func TestDoctorJSONOnDaemonStatePinMismatch(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(handleGatewayHealthz))
	defer srv.Close()
	gwURL := "wss" + strings.TrimPrefix(srv.URL, "https") + "/"

	dir := t.TempDir()
	// Pin a deliberately wrong sha256 so cert_pin fails in doctor --json!
	_ = state.SaveDaemon(filepath.Join(dir, "state.json"), &state.DaemonState{
		Version:    state.CurrentVersion,
		DaemonName: "lab01",
		APIKey:     "tok",
		Gateway: state.GatewayRef{
			URL:     gwURL,
			CertPin: auth.CertFingerprintSHA256([]byte("wrong-cert")),
		},
		E2EMode: "disabled",
	})

	stdout, stderr, err := execRootArgs(t, "doctor", "--state-dir", dir, "--json")
	if err == nil {
		t.Fatal("expected doctor --json to fail on pin mismatch")
	}
	if stderr != "" {
		t.Fatalf("expected empty stderr on doctor --json failure, got: %q", stderr)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(stdout), &parsed); err != nil {
		t.Fatalf("unmarshal doctor failure JSON: %v (%q)", err, stdout)
	}
	if parsed["_schema"] != float64(1) || parsed["ok"] != false || parsed["role"] != "daemon" || parsed["stage"] != "cert_pin" {
		t.Fatalf("unexpected doctor failure JSON: %+v", parsed)
	}
}
