package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/pw0rld/agbridge/internal/auth"
	"github.com/pw0rld/agbridge/internal/e2e"
	"github.com/pw0rld/agbridge/internal/gateway"
	"github.com/pw0rld/agbridge/internal/state"
)

func newEnrollCmd() *cobra.Command {
	var (
		gatewayURL  string
		token       string
		tlsMode     string
		serviceUser string
		noService   bool
	)
	cmd := &cobra.Command{
		Use:   "enroll",
		Short: "Enroll this device with a gateway using a one-shot token",
		RunE: func(cmd *cobra.Command, args []string) error {
			if gatewayURL == "" || token == "" {
				return cliError("bad_payload", "--gateway and --token both required", false)
			}
			timeout := g.timeout
			if timeout <= 0 {
				timeout = defaultCLITimeout
			}
			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			ctx, cancel := context.WithTimeout(baseCtx, timeout)
			defer cancel()

			// Leave stateDir empty when not given; runEnroll defaults it
			// once the role + service user are known (a root-installed
			// daemon service defaults its state under the service user's
			// home, not root's).
			return runEnroll(ctx, gatewayURL, token, g.stateDir, tlsMode, serviceUser, !noService, g.json, cmd.ErrOrStderr(), cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&gatewayURL, "gateway", "", "gateway URL (e.g. wss://gw.example.com/)")
	cmd.Flags().StringVar(&token, "token", "", "enrollment token (et_…)")
	cmd.Flags().StringVar(&tlsMode, "tls-mode", "pin", "gateway TLS mode: pin (origin cert pin) or webpki (system CA, Cloudflare-compatible)")
	cmd.Flags().StringVar(&serviceUser, "service-user", "", "daemon-only, root install: OS user the daemon service runs as (default: auto-detect a non-root account)")
	cmd.Flags().BoolVar(&noService, "no-start-service", false, "daemon-only: skip installing/starting the systemd service")
	return cmd
}

type enrollStep struct {
	Stage     string `json:"stage"`
	OK        bool   `json:"ok"`
	Message   string `json:"message,omitempty"`
	ElapsedMs int    `json:"elapsed_ms"`
}

type enrollOutcome struct {
	Schema       int          `json:"_schema"`
	OK           bool         `json:"ok"`
	Stage        string       `json:"stage,omitempty"` // failed stage name (only when !OK)
	Error        string       `json:"error,omitempty"`
	DeviceID     string       `json:"device_id,omitempty"`
	Role         string       `json:"role,omitempty"`
	StatePath    string       `json:"state_path,omitempty"`
	Service      string       `json:"service,omitempty"`      // installed unit name (daemon)
	ServiceMode  string       `json:"service_mode,omitempty"` // "system" | "user"
	ServiceUser  string       `json:"service_user,omitempty"` // system mode: the run-as account
	ServiceOK    bool         `json:"service_ok,omitempty"`
	ServiceError string       `json:"service_error,omitempty"`
	Steps        []enrollStep `json:"steps"`
}

type gatewayEndpoint struct {
	hostname   string
	port       string
	dialAddr   string
	healthzURL string
	enrollURL  string
}

func parseGatewayEndpoint(gwURL string) (gatewayEndpoint, error) {
	u, err := url.Parse(gwURL)
	if err != nil {
		return gatewayEndpoint{}, fmt.Errorf("invalid --gateway: %w", err)
	}
	if u.Host == "" || u.Hostname() == "" {
		return gatewayEndpoint{}, errors.New("missing gateway host in URL")
	}
	hostname := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	dialAddr := net.JoinHostPort(hostname, port)
	return gatewayEndpoint{
		hostname:   hostname,
		port:       port,
		dialAddr:   dialAddr,
		healthzURL: buildGatewayHTTPURL(u, dialAddr, "/healthz"),
		enrollURL:  buildGatewayHTTPURL(u, dialAddr, "/v1/enroll"),
	}, nil
}

func buildGatewayHTTPURL(u *url.URL, hostPort, relPath string) string {
	base := strings.TrimSuffix(u.Path, "/")
	joined := path.Join("/", base, strings.TrimPrefix(relPath, "/"))
	out := &url.URL{
		Scheme: "https",
		Host:   hostPort,
		Path:   joined,
	}
	return out.String()
}

// probeGatewayHTTPS executes the 5 diagnostic stages (dns_resolve, tcp_connect,
// tls_handshake, cert_pin, http_reachable) using a real HTTPS GET to /healthz
// so the gateway never logs spurious `http: TLS handshake error: EOF` lines.
func probeGatewayHTTPS(
	ctx context.Context,
	ep gatewayEndpoint,
	tlsMode string,
	expectedPin string,
	report func(stage string, ok bool, msg string, dur time.Duration),
) (pin string, failedStage string, err error) {
	// Stage 1: DNS resolution
	t0 := time.Now()
	dnsAddrs, err := net.DefaultResolver.LookupHost(ctx, ep.hostname)
	if err != nil {
		report("dns_resolve", false, err.Error(), time.Since(t0))
		return "", "dns_resolve", err
	}
	report("dns_resolve", true, fmt.Sprintf("%d address(es)", len(dnsAddrs)), time.Since(t0))

	tlsCfg, err := auth.EnrollTLSConfig(tlsMode)
	if err != nil {
		report("tls_handshake", false, err.Error(), 0)
		return "", "tls_handshake", err
	}

	var (
		mu           sync.Mutex
		tcpConnected bool
		tcpDur       time.Duration
		tlsStart     time.Time
		tlsDone      bool
		tlsDur       time.Duration
		tlsErr       error
		peerCerts    []*x509.Certificate
	)

	tr := &http.Transport{
		TLSClientConfig:   tlsCfg.Clone(),
		DisableKeepAlives: true,
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			start := time.Now()
			c, derr := (&net.Dialer{}).DialContext(dctx, network, ep.dialAddr)
			dur := time.Since(start)
			mu.Lock()
			tcpDur = dur
			tcpConnected = derr == nil
			mu.Unlock()
			return c, derr
		},
	}
	defer tr.CloseIdleConnections()

	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() {
			mu.Lock()
			tlsStart = time.Now()
			mu.Unlock()
		},
		TLSHandshakeDone: func(cs tls.ConnectionState, herr error) {
			mu.Lock()
			if !tlsStart.IsZero() {
				tlsDur = time.Since(tlsStart)
			}
			tlsErr = herr
			if herr == nil {
				tlsDone = true
				peerCerts = cs.PeerCertificates
			}
			mu.Unlock()
		},
	}

	httpStart := time.Now()
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, ep.healthzURL, nil)
	if err != nil {
		report("http_reachable", false, err.Error(), 0)
		return "", "http_reachable", err
	}
	cl := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, doErr := cl.Do(req)
	totalDur := time.Since(httpStart)
	if resp != nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		mu.Lock()
		if len(peerCerts) == 0 && resp.TLS != nil {
			peerCerts = resp.TLS.PeerCertificates
		}
		mu.Unlock()
	}

	mu.Lock()
	gotTCP := tcpConnected
	gotTCPDur := tcpDur
	gotTLS := tlsDone
	gotTLSDur := tlsDur
	gotTLSErr := tlsErr
	certs := peerCerts
	mu.Unlock()

	// Stage 2: TCP connect
	if !gotTCP {
		report("tcp_connect", false, doErr.Error(), gotTCPDur)
		return "", "tcp_connect", doErr
	}
	report("tcp_connect", true, "", gotTCPDur)

	// Stage 3: TLS handshake
	if !gotTLS {
		terr := gotTLSErr
		if terr == nil {
			terr = doErr
		}
		report("tls_handshake", false, terr.Error(), gotTLSDur)
		return "", "tls_handshake", terr
	}
	if len(certs) == 0 {
		noCertErr := errors.New("no peer cert")
		report("tls_handshake", false, noCertErr.Error(), gotTLSDur)
		return "", "tls_handshake", noCertErr
	}
	report("tls_handshake", true, fmt.Sprintf("TLS 1.3 OK (%s)", tlsMode), gotTLSDur)

	// Stage 4: Certificate pin
	pinStart := time.Now()
	pin = auth.CertFingerprintSHA256(certs[0].Raw)
	if tlsMode == auth.GatewayTLSModePin && expectedPin != "" && pin != expectedPin {
		report("cert_pin", false, fmt.Sprintf("local=%s pinned=%s", pin, expectedPin), time.Since(pinStart))
		return "", "cert_pin", errors.New("cert pin mismatch — possible MITM or legitimate rotation; re-enroll to update")
	}
	if tlsMode == auth.GatewayTLSModeWebPKI {
		report("cert_pin", true, fmt.Sprintf("%s (diagnostic only; webpki mode)", pin), time.Since(pinStart))
	} else {
		report("cert_pin", true, pin, time.Since(pinStart))
	}

	// Stage 5: HTTP reachability (any valid HTTP response status — including 200 or 404 on older gateways — proves HTTPS reachability)
	httpDur := totalDur - gotTCPDur - gotTLSDur
	if httpDur < 0 {
		httpDur = 0
	}
	if doErr != nil {
		report("http_reachable", false, doErr.Error(), httpDur)
		return "", "http_reachable", doErr
	}
	report("http_reachable", true, fmt.Sprintf("HTTP %d", resp.StatusCode), httpDur)
	return pin, "", nil
}

func runEnroll(ctx context.Context, gwURL, tokenStr, stateDir, tlsMode, serviceUser string, startService bool, emitJSON bool, stderr, stdout io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultCLITimeout)
		defer cancel()
	}

	outcome := enrollOutcome{
		Schema: schemaVersion,
		Steps:  []enrollStep{},
	}

	report := func(stage string, ok bool, msg string, dur time.Duration) {
		outcome.Steps = append(outcome.Steps, enrollStep{
			Stage: stage, OK: ok, Message: msg, ElapsedMs: int(dur / time.Millisecond),
		})
		if !emitJSON {
			mark := "✓"
			if !ok {
				mark = "✗"
			}
			fmt.Fprintf(stderr, "  [%s] %-20s  %s\n", mark, stage, dur.Round(time.Millisecond))
			if msg != "" {
				fmt.Fprintf(stderr, "        %s\n", msg)
			}
		}
	}
	fail := func(stage string, err error) error {
		outcome.Stage = stage
		outcome.Error = err.Error()
		wrapped := cliError(stage, fmt.Sprintf("%s: %v", stage, err), false)
		if emitJSON {
			_ = json.NewEncoder(stdout).Encode(outcome)
			return markAlreadyReported(wrapped)
		}
		return wrapped
	}

	tlsMode, err := auth.NormalizeGatewayTLSMode(tlsMode)
	if err != nil {
		return fail("tls_mode", err)
	}

	ep, err := parseGatewayEndpoint(gwURL)
	if err != nil {
		return fail("url_parse", err)
	}

	pin, failedStage, err := probeGatewayHTTPS(ctx, ep, tlsMode, "", report)
	if err != nil {
		return fail(failedStage, err)
	}

	// Generate device noise keypair locally.
	devKey, err := e2e.GenerateStatic()
	if err != nil {
		return fail("noise_keygen", err)
	}

	// Stage 6: token exchange — CRITICAL (S-1): in pin mode, bind the HTTPS
	// client's TLS handshake to the exact certificate pin observed in Stage 4
	// BEFORE transmitting the secret one-shot token over the network.
	t0 := time.Now()
	pinnedTLS, err := auth.EnrollTLSConfig(tlsMode)
	if err != nil {
		report("token_exchange", false, err.Error(), time.Since(t0))
		return fail("token_exchange", err)
	}
	if tlsMode == auth.GatewayTLSModePin {
		if err := auth.AttachCertPin(pinnedTLS, pin); err != nil {
			report("token_exchange", false, err.Error(), time.Since(t0))
			return fail("token_exchange", err)
		}
	}
	enrollTr := &http.Transport{
		TLSClientConfig:   pinnedTLS,
		DisableKeepAlives: true,
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(dctx, network, ep.dialAddr)
		},
	}
	defer enrollTr.CloseIdleConnections()
	enrollClient := &http.Client{
		Transport: enrollTr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	reqBody, _ := json.Marshal(gateway.EnrollRequest{
		Token:           tokenStr,
		DevicePubkeyB64: devKey.PubBase64(),
	})
	postReq, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.enrollURL, bytes.NewReader(reqBody))
	if err != nil {
		report("token_exchange", false, err.Error(), time.Since(t0))
		return fail("token_exchange", err)
	}
	postReq.Header.Set("Content-Type", "application/json")

	resp, err := enrollClient.Do(postReq)
	if err != nil {
		report("token_exchange", false, err.Error(), time.Since(t0))
		return fail("token_exchange", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		buf := new(bytes.Buffer)
		_, _ = buf.ReadFrom(resp.Body)
		msg := strings.TrimSpace(buf.String())
		report("token_exchange", false, fmt.Sprintf("status %d: %s", resp.StatusCode, msg), time.Since(t0))
		return fail("token_exchange", fmt.Errorf("status %d: %s", resp.StatusCode, msg))
	}
	var enrollResp gateway.EnrollResponse
	if err := json.NewDecoder(resp.Body).Decode(&enrollResp); err != nil {
		report("token_exchange", false, err.Error(), time.Since(t0))
		return fail("token_exchange", err)
	}
	// Defense-in-depth cross-check of gateway-reported pin against pinned TLS cert.
	if tlsMode == auth.GatewayTLSModePin && enrollResp.CertPin != pin {
		report("token_exchange", false, fmt.Sprintf("pin mismatch: local=%s remote=%s", pin, enrollResp.CertPin), time.Since(t0))
		return fail("token_exchange", fmt.Errorf("cert pin mismatch"))
	}
	role := "bridge"
	if enrollResp.TargetDaemon == "" && len(enrollResp.Targets) == 0 {
		role = "daemon"
	}
	if runtime.GOOS == "windows" && role == "daemon" {
		return fail("device_role", fmt.Errorf("Windows supports the CLI client only; create a bridge device and enroll with its token (this daemon token has already been exchanged)"))
	}
	report("token_exchange", true, fmt.Sprintf("device_id=%s role=%s", enrollResp.DeviceID, role), time.Since(t0))

	// Decide how the daemon service will be installed (and thus where
	// state should live) BEFORE writing state: a root-installed system
	// service runs as a non-root user and defaults its state under that
	// user's home, not /root — which the service user can't traverse.
	stateDirExplicit := stateDir != ""
	var svcPlan daemonServicePlan
	var svcPlanErr error
	if role == "daemon" && (startService || serviceUser != "") {
		svcPlan, svcPlanErr = planDaemonService(os.Geteuid(), serviceUser, stateDir, stateDirExplicit, osUserLookup{})
		if svcPlanErr != nil && serviceUser != "" && !startService {
			return fail("service_user", svcPlanErr)
		}
		if svcPlanErr == nil && svcPlan.StateDir != "" {
			stateDir = svcPlan.StateDir
		}
	}
	if stateDir == "" {
		stateDir = defaultStateDir()
	}

	// Stage 7: save state.json + key file (with full no-symlink validation across all components)
	t0 = time.Now()
	if svcPlan.System || os.Geteuid() == 0 {
		if err := ensureNoSymlinkPath(stateDir); err != nil {
			report("save_state", false, err.Error(), time.Since(t0))
			return fail("save_state", fmt.Errorf("unsafe state dir: %w", err))
		}
		if err := mkdirAllNoSymlink(stateDir, 0o700); err != nil {
			report("save_state", false, err.Error(), time.Since(t0))
			return fail("save_state", err)
		}
	} else {
		if fi, lerr := os.Lstat(stateDir); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			err := fmt.Errorf("refusing to use symlinked state dir %q", stateDir)
			report("save_state", false, err.Error(), time.Since(t0))
			return fail("save_state", err)
		}
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			report("save_state", false, err.Error(), time.Since(t0))
			return fail("save_state", err)
		}
	}
	if err := ensureNoSymlinkTree(stateDir); err != nil {
		report("save_state", false, err.Error(), time.Since(t0))
		return fail("save_state", err)
	}

	keyPath := filepath.Join(stateDir, role+"_noise.key")
	if err := devKey.Save(keyPath); err != nil {
		report("save_state", false, err.Error(), time.Since(t0))
		return fail("save_state", err)
	}

	statePath := filepath.Join(stateDir, "state.json")
	switch role {
	case "bridge":
		knownDaemons, defaultTarget := buildKnownDaemons(enrollResp)
		bs := &state.BridgeState{
			Version:             state.CurrentVersion,
			DeviceID:            enrollResp.DeviceID,
			AgentName:           enrollResp.Name,
			APIKey:              enrollResp.APIKey,
			Gateway:             state.GatewayRef{URL: gwURL, CertPin: certPinForState(tlsMode, enrollResp.CertPin), TLSMode: tlsModeForState(tlsMode)},
			BridgeStaticKeyPath: keyPath,
			E2EMode:             enrollResp.E2EMode,
			DefaultTarget:       defaultTarget,
			KnownDaemons:        knownDaemons,
			EnrolledAt:          time.Now(),
		}
		if err := state.SaveBridge(statePath, bs); err != nil {
			report("save_state", false, err.Error(), time.Since(t0))
			return fail("save_state", err)
		}
	case "daemon":
		ds := &state.DaemonState{
			Version:              state.CurrentVersion,
			DeviceID:             enrollResp.DeviceID,
			DaemonName:           enrollResp.Name,
			APIKey:               enrollResp.APIKey,
			Gateway:              state.GatewayRef{URL: gwURL, CertPin: certPinForState(tlsMode, enrollResp.CertPin), TLSMode: tlsModeForState(tlsMode)},
			NoiseStaticKeyPath:   keyPath,
			E2EMode:              enrollResp.E2EMode,
			ExecEnabled:          enrollResp.ExecEnabled,
			EnvAllowlist:         enrollResp.EnvAllowlist,
			ForbiddenPorts:       enrollResp.ForbiddenPorts,
			AllowedBridgePubkeys: enrollResp.AllowedBridgePubkeys,
			DefaultWorkingDir:    enrollResp.DefaultWorkingDir,
			EnrolledAt:           time.Now(),
		}
		if err := state.SaveDaemon(statePath, ds); err != nil {
			report("save_state", false, err.Error(), time.Since(t0))
			return fail("save_state", err)
		}
		if svcPlan.System && svcPlan.User != nil {
			if err := chownStateTree(stateDir, svcPlan.User); err != nil {
				report("save_state", false, err.Error(), time.Since(t0))
				return fail("save_state", fmt.Errorf("chown %s to %s: %w", stateDir, svcPlan.User.Name, err))
			}
		}
	}
	report("save_state", true, statePath, time.Since(t0))

	outcome.OK = true
	outcome.DeviceID = enrollResp.DeviceID
	outcome.Role = role
	outcome.StatePath = statePath

	// For daemons, install a systemd service so it survives logout/reboot
	// (unless the operator opted out). Best-effort: a failure here doesn't
	// fail enroll — we fall back to printing manual start instructions.
	var svc daemonServiceResult
	if role == "daemon" && startService {
		svc = installDaemonService(ctx, stateDir, svcPlan, svcPlanErr)
		outcome.Service = svc.Name
		outcome.ServiceMode = svc.Mode
		outcome.ServiceUser = svc.ServiceUser
		outcome.ServiceOK = svc.OK
		if svc.Err != nil {
			outcome.ServiceError = svc.Err.Error()
		}
	}

	if emitJSON {
		return json.NewEncoder(stdout).Encode(outcome)
	}
	if role == "bridge" {
		_, defTarget := buildKnownDaemons(enrollResp)
		fmt.Fprintf(stdout, "✓ Enrolled as bridge %q\n", enrollResp.Name)
		fmt.Fprintf(stdout, "✓ Gateway: %s\n", gwURL)
		fmt.Fprintf(stdout, "✓ Default target: %s\n", defTarget)
		fmt.Fprintf(stdout, "✓ Config written to: %s\n\n", statePath)
		fmt.Fprintln(stdout, "Next: try `agbridge status` to verify the connection.")
		fmt.Fprintln(stdout, "Then `agbridge ai-help` for the AI usage cheat sheet.")
	} else {
		fmt.Fprintf(stdout, "✓ Enrolled as daemon %q\n", enrollResp.Name)
		fmt.Fprintf(stdout, "✓ Gateway: %s\n", gwURL)
		fmt.Fprintf(stdout, "✓ Config written to: %s\n\n", statePath)
		printDaemonServiceResult(stdout, stateDir, svc, startService)
	}
	return nil
}

func certPinForState(tlsMode, pin string) string {
	if tlsMode == auth.GatewayTLSModeWebPKI {
		return ""
	}
	return pin
}

func tlsModeForState(tlsMode string) string {
	if tlsMode == auth.GatewayTLSModePin {
		return ""
	}
	return tlsMode
}

func defaultStateDir() string {
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".config", "agbridge")
	}
	return "."
}

// buildKnownDaemons turns an enroll response into the local KnownDaemons
// pin map plus the default target. A multi-target response populates one
// DaemonRef per Targets entry; an older single-target response (Targets
// empty) falls back to the legacy TargetDaemon/DaemonPubkey pair.
func buildKnownDaemons(resp gateway.EnrollResponse) (map[string]state.DaemonRef, string) {
	out := map[string]state.DaemonRef{}
	if len(resp.Targets) > 0 {
		for _, t := range resp.Targets {
			out[t.Name] = state.DaemonRef{
				Pubkey:    t.DaemonPubkey,
				PinSource: "control-plane",
				FirstSeen: time.Now(),
			}
		}
		return out, resp.Targets[0].Name
	}
	out[resp.TargetDaemon] = state.DaemonRef{
		Pubkey:    resp.DaemonPubkey,
		PinSource: "control-plane",
		FirstSeen: time.Now(),
	}
	return out, resp.TargetDaemon
}
