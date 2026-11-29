package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/pw0rld/agbridge/internal/audit"
	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/gateway"
	"github.com/pw0rld/agbridge/internal/pki"
	"github.com/pw0rld/agbridge/internal/state"
)

const gatewayDrainTimeout = 5 * time.Second

// gatewayStatePollInterval controls how frequently a running `agbridge gateway`
// polls gateway.yaml and gateway-state.json on disk for external credential
// updates (such as `agbridge gateway-revoke`). Tests may lower this interval.
var gatewayStatePollInterval = 500 * time.Millisecond

func newGatewayCmd() *cobra.Command {
	var (
		cfgPath  string
		certPath string
		keyPath  string
	)
	cmd := &cobra.Command{
		Use:   "gateway",
		Short: "Run the gateway server",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfgFP, err := statFileFingerprint(cfgPath)
			if err != nil {
				return err
			}
			cfg, err := config.LoadGateway(cfgPath)
			if err != nil {
				return err
			}
			cert, err := tls.LoadX509KeyPair(certPath, keyPath)
			if err != nil {
				return fmt.Errorf("load tls keypair: %w", err)
			}
			tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}

			// Compute the cert SHA-256 pin once so enroll responses can include it.
			certPEM, err := os.ReadFile(certPath)
			if err != nil {
				return fmt.Errorf("read cert: %w", err)
			}
			pin, err := pki.PinFromCertPEM(certPEM)
			if err != nil {
				return err
			}

			aud, err := audit.OpenWith(cfg.AuditPath, audit.Options{
				MaxBytes:   cfg.AuditMaxBytes,
				MaxBackups: cfg.AuditMaxBackups,
			})
			if err != nil {
				return fmt.Errorf("open audit: %w", err)
			}
			defer aud.Close()

			parentCtx := cmd.Context()
			if parentCtx == nil {
				parentCtx = context.Background()
			}
			ctx, cancel := signal.NotifyContext(parentCtx, os.Interrupt, syscall.SIGTERM)
			defer cancel()

			// Wire enrollment endpoint on /v1/enroll and probe on /healthz.
			tokensPath := gatewayTokensPath(cfgPath)
			gwStatePath := gatewayStatePath(cfgPath)
			tokenStore, err := gateway.NewTokenStore(tokensPath)
			if err != nil {
				return fmt.Errorf("token store: %w", err)
			}
			gwState := hydrateGatewayState(cfg, tokensPath)
			prior, stateFP, err := loadGatewayStateAndFingerprintLocked(gwStatePath)
			if err != nil {
				return fmt.Errorf("load gateway state %s: %w", gwStatePath, err)
			}
			if prior != nil {
				mergeGatewayState(gwState, prior, cfg)
			}
			publicURL := cfg.PublicURL
			if publicURL == "" {
				publicURL = "wss://" + cfg.Listen + "/"
			}
			enrollSrv := &gateway.EnrollServer{
				Tokens:        tokenStore,
				State:         gwState,
				StatePath:     gwStatePath,
				GatewayURL:    publicURL,
				CertPinSource: func() string { return pin },
			}

			mux := newGatewayMux(enrollSrv)
			inst, err := gateway.RunWithHandler(ctx, tlsCfg, cfg, aud, mux)
			if err != nil {
				return err
			}
			// Wire EnrollServer to live CredRegistry and SessionTable so onboarded
			// or re-enrolled devices take effect and drop rotated sessions immediately.
			enrollSrv.Live = inst.Creds
			enrollSrv.Sessions = inst.Sessions
			slog.Info("gateway listening", "addr", inst.Addr.String(), "enroll", "/v1/enroll", "healthz", "/healthz")

			initialFP := gatewayFilesFingerprint{cfg: cfgFP, state: stateFP}
			_, waitReload := startGatewayReloadLoops(ctx, cfgPath, tokensPath, gwStatePath, inst, enrollSrv, initialFP)

			<-ctx.Done()
			waitReload()
			_ = inst.Close()
			drainCtx, drainCancel := context.WithTimeout(context.Background(), gatewayDrainTimeout)
			if err := inst.Wait(drainCtx); err != nil {
				slog.Warn("gateway shutdown drain timed out", "err", err)
			}
			drainCancel()
			return nil
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "", "path to gateway YAML config")
	cmd.Flags().StringVar(&certPath, "cert", "", "path to PEM cert file")
	cmd.Flags().StringVar(&keyPath, "key", "", "path to PEM key file")
	_ = cmd.MarkFlagRequired("config")
	_ = cmd.MarkFlagRequired("cert")
	_ = cmd.MarkFlagRequired("key")
	return cmd
}

func newGatewayMux(enrollSrv *gateway.EnrollServer) *http.ServeMux {
	mux := http.NewServeMux()
	if enrollSrv != nil {
		mux.HandleFunc("/v1/enroll", enrollSrv.HandleEnroll)
	}
	mux.HandleFunc("/healthz", handleGatewayHealthz)
	return mux
}

func handleGatewayHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte(`{"ok":true}` + "\n"))
	}
}

type fileFingerprint struct {
	exists          bool
	modTimeUnixNano int64
	size            int64
	info            os.FileInfo
}

func (f fileFingerprint) equal(other fileFingerprint) bool {
	if f.exists != other.exists {
		return false
	}
	if !f.exists {
		return true
	}
	if f.modTimeUnixNano != other.modTimeUnixNano || f.size != other.size {
		return false
	}
	if f.info != nil && other.info != nil && !os.SameFile(f.info, other.info) {
		return false
	}
	return true
}

type gatewayFilesFingerprint struct {
	cfg   fileFingerprint
	state fileFingerprint
}

func (p gatewayFilesFingerprint) equal(other gatewayFilesFingerprint) bool {
	return p.cfg.equal(other.cfg) && p.state.equal(other.state)
}

func statFileFingerprint(path string) (fileFingerprint, error) {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fileFingerprint{exists: false}, nil
		}
		return fileFingerprint{}, err
	}
	return fileFingerprint{
		exists:          true,
		modTimeUnixNano: info.ModTime().UnixNano(),
		size:            info.Size(),
		info:            info,
	}, nil
}

func statGatewayFiles(cfgPath, gwStatePath string) (gatewayFilesFingerprint, error) {
	cfgFP, err := statFileFingerprint(cfgPath)
	if err != nil {
		return gatewayFilesFingerprint{}, fmt.Errorf("stat config %s: %w", cfgPath, err)
	}
	stateFP, err := statFileFingerprint(gwStatePath)
	if err != nil {
		return gatewayFilesFingerprint{}, fmt.Errorf("stat gateway state %s: %w", gwStatePath, err)
	}
	return gatewayFilesFingerprint{cfg: cfgFP, state: stateFP}, nil
}

// gatewayReloader serializes SIGHUP reloads and periodic gateway-state.json /
// gateway.yaml watcher ticks via reloadMu so concurrent reloads never race.
type gatewayReloader struct {
	reloadMu    sync.Mutex
	cfgPath     string
	tokensPath  string
	gwStatePath string
	inst        *gateway.Instance
	enrollSrv   *gateway.EnrollServer
	lastLoaded  gatewayFilesFingerprint
	lastFailed  *gatewayFilesFingerprint
}

func newGatewayReloader(
	cfgPath, tokensPath, gwStatePath string,
	inst *gateway.Instance,
	enrollSrv *gateway.EnrollServer,
	initialFP gatewayFilesFingerprint,
) *gatewayReloader {
	return &gatewayReloader{
		cfgPath:     cfgPath,
		tokensPath:  tokensPath,
		gwStatePath: gwStatePath,
		inst:        inst,
		enrollSrv:   enrollSrv,
		lastLoaded:  initialFP,
	}
}

func (r *gatewayReloader) reloadOnSIGHUP() ([]string, error) {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	revoked, fp, err := reloadGatewayState(r.cfgPath, r.tokensPath, r.gwStatePath, r.inst, r.enrollSrv)
	if err != nil {
		return nil, err
	}
	r.lastLoaded = fp
	r.lastFailed = nil
	return revoked, nil
}

func (r *gatewayReloader) pollOnce() (bool, []string, error) {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()

	currentFP, err := statGatewayFiles(r.cfgPath, r.gwStatePath)
	if err != nil {
		return false, nil, err
	}
	if currentFP.equal(r.lastLoaded) {
		r.lastFailed = nil
		return false, nil, nil
	}
	if r.lastFailed != nil && currentFP.equal(*r.lastFailed) {
		return false, nil, nil
	}

	revoked, loadedFP, err := reloadGatewayState(r.cfgPath, r.tokensPath, r.gwStatePath, r.inst, r.enrollSrv)
	if err != nil {
		failed := currentFP
		r.lastFailed = &failed
		return true, nil, err
	}
	r.lastLoaded = loadedFP
	r.lastFailed = nil
	return true, revoked, nil
}

func (r *gatewayReloader) watch(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			reloaded, revoked, rerr := r.pollOnce()
			if rerr != nil {
				slog.Error("gateway state auto-reload failed", "err", rerr)
				continue
			}
			if !reloaded {
				continue
			}
			if len(revoked) > 0 {
				slog.Info("gateway state auto-reloaded; revoked sessions", "count", len(revoked), "sessions", revoked)
			} else {
				slog.Info("gateway state auto-reloaded; no revocations")
			}
		}
	}
}

func startGatewayReloadLoops(
	ctx context.Context,
	cfgPath, tokensPath, gwStatePath string,
	inst *gateway.Instance,
	enrollSrv *gateway.EnrollServer,
	initialFP gatewayFilesFingerprint,
) (*gatewayReloader, func()) {
	reloader := newGatewayReloader(cfgPath, tokensPath, gwStatePath, inst, enrollSrv, initialFP)

	var wg sync.WaitGroup
	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer signal.Stop(hupCh)
		for {
			select {
			case <-ctx.Done():
				return
			case <-hupCh:
				revoked, rerr := reloader.reloadOnSIGHUP()
				if rerr != nil {
					slog.Error("SIGHUP reload failed", "err", rerr)
					continue
				}
				if len(revoked) > 0 {
					slog.Info("SIGHUP reloaded; revoked sessions", "count", len(revoked), "sessions", revoked)
				} else {
					slog.Info("SIGHUP reloaded; no revocations")
				}
			}
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		reloader.watch(ctx, gatewayStatePollInterval)
	}()

	return reloader, wg.Wait
}

func loadGatewayStateLocked(gwStatePath string) (*state.GatewayState, error) {
	prior, _, err := loadGatewayStateAndFingerprintLocked(gwStatePath)
	return prior, err
}

func loadGatewayStateAndFingerprintLocked(gwStatePath string) (*state.GatewayState, fileFingerprint, error) {
	var (
		prior *state.GatewayState
		fp    fileFingerprint
	)
	err := state.WithFileLock(gwStatePath, func() error {
		sfp, serr := statFileFingerprint(gwStatePath)
		if serr != nil {
			return serr
		}
		fp = sfp
		if !sfp.exists {
			return nil
		}
		p, lerr := state.LoadGateway(gwStatePath)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				fp = fileFingerprint{exists: false}
				return nil
			}
			return lerr
		}
		prior = p
		return nil
	})
	if err != nil {
		return nil, fileFingerprint{}, err
	}
	return prior, fp, nil
}

func reloadGatewayOnSIGHUP(
	cfgPath, tokensPath, gwStatePath string,
	inst *gateway.Instance,
	enrollSrv *gateway.EnrollServer,
) ([]string, error) {
	revoked, _, err := reloadGatewayState(cfgPath, tokensPath, gwStatePath, inst, enrollSrv)
	return revoked, err
}

func reloadGatewayState(
	cfgPath, tokensPath, gwStatePath string,
	inst *gateway.Instance,
	enrollSrv *gateway.EnrollServer,
) ([]string, gatewayFilesFingerprint, error) {
	var fp gatewayFilesFingerprint
	err := enrollSrv.WithStateLock(func(syncState func(*state.GatewayState)) error {
		cfgFP, serr := statFileFingerprint(cfgPath)
		if serr != nil {
			return serr
		}
		newCfg, lerr := config.LoadGateway(cfgPath)
		if lerr != nil {
			return lerr
		}
		prior, stateFP, gerr := loadGatewayStateAndFingerprintLocked(gwStatePath)
		if gerr != nil {
			return fmt.Errorf("load gateway state %s: %w", gwStatePath, gerr)
		}
		freshState := hydrateGatewayState(newCfg, tokensPath)
		if prior != nil {
			mergeGatewayState(freshState, prior, newCfg)
		}
		syncState(freshState)
		inst.Creds.Replace(newCfg)
		fp = gatewayFilesFingerprint{cfg: cfgFP, state: stateFP}
		return nil
	})
	if err != nil {
		return nil, gatewayFilesFingerprint{}, err
	}
	return inst.Sessions.Revoke(inst.Creds), fp, nil
}

// gatewayTokensPath returns the tokens.json path co-located with gateway.yaml.
func gatewayTokensPath(cfgPath string) string {
	return filepath.Join(filepath.Dir(cfgPath), "tokens.json")
}

// gatewayStatePath returns the gateway-state.json path co-located with gateway.yaml.
func gatewayStatePath(cfgPath string) string {
	return filepath.Join(filepath.Dir(cfgPath), "gateway-state.json")
}

// hydrateGatewayState builds an initial state.GatewayState from the
// loaded yaml config. EnrollServer mutates this struct as devices
// enroll, and persists to gateway-state.json so the additions survive
// restart.
func hydrateGatewayState(cfg *config.GatewayConfig, tokensPath string) *state.GatewayState {
	gs := &state.GatewayState{
		Version:         state.CurrentVersion,
		Listen:          cfg.Listen,
		AuditPath:       cfg.AuditPath,
		AuditMaxBytes:   cfg.AuditMaxBytes,
		AuditMaxBackups: cfg.AuditMaxBackups,
		TokensPath:      tokensPath,
	}
	for _, a := range cfg.Agents {
		gs.Agents = append(gs.Agents, state.AgentEntry{
			Name:           a.Name,
			APIKeyHash:     a.APIKeyHash,
			AllowedDaemons: a.AllowedDaemons,
		})
	}
	for _, d := range cfg.Daemons {
		gs.Daemons = append(gs.Daemons, state.DaemonEntry{
			Name:      d.Name,
			TokenHash: d.TokenHash,
		})
	}
	return gs
}

// mergeGatewayState folds entries from a previously-persisted gateway-state.json
// into the freshly-hydrated state and into the loaded config so that
// CredRegistry sees them. Only adds entries not already present by name.
func mergeGatewayState(into *state.GatewayState, prior *state.GatewayState, cfg *config.GatewayConfig) {
	have := map[string]bool{}
	for _, a := range into.Agents {
		have["a/"+a.Name] = true
	}
	for _, d := range into.Daemons {
		have["d/"+d.Name] = true
	}
	for _, a := range prior.Agents {
		if !have["a/"+a.Name] {
			into.Agents = append(into.Agents, a)
			cfg.Agents = append(cfg.Agents, config.AgentEntry{
				Name:           a.Name,
				APIKeyHash:     a.APIKeyHash,
				AllowedDaemons: a.AllowedDaemons,
			})
		}
	}
	for _, d := range prior.Daemons {
		if !have["d/"+d.Name] {
			into.Daemons = append(into.Daemons, d)
			cfg.Daemons = append(cfg.Daemons, config.DaemonEntry{
				Name:      d.Name,
				TokenHash: d.TokenHash,
			})
		}
	}
}
