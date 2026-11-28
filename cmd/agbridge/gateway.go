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

			ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer cancel()

			// Wire enrollment endpoint on /v1/enroll and probe on /healthz.
			tokensPath := gatewayTokensPath(cfgPath)
			gwStatePath := gatewayStatePath(cfgPath)
			tokenStore, err := gateway.NewTokenStore(tokensPath)
			if err != nil {
				return fmt.Errorf("token store: %w", err)
			}
			gwState := hydrateGatewayState(cfg, tokensPath)
			prior, err := loadGatewayStateLocked(gwStatePath)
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

			hupCh := make(chan os.Signal, 1)
			signal.Notify(hupCh, syscall.SIGHUP)
			defer signal.Stop(hupCh)
			go func() {
				for {
					select {
					case <-ctx.Done():
						return
					case <-hupCh:
						revoked, rerr := reloadGatewayOnSIGHUP(cfgPath, tokensPath, gwStatePath, inst, enrollSrv)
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

			<-ctx.Done()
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

func loadGatewayStateLocked(gwStatePath string) (*state.GatewayState, error) {
	var prior *state.GatewayState
	err := state.WithFileLock(gwStatePath, func() error {
		p, lerr := state.LoadGateway(gwStatePath)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				return nil
			}
			return lerr
		}
		prior = p
		return nil
	})
	if err != nil {
		return nil, err
	}
	return prior, nil
}

func reloadGatewayOnSIGHUP(
	cfgPath, tokensPath, gwStatePath string,
	inst *gateway.Instance,
	enrollSrv *gateway.EnrollServer,
) ([]string, error) {
	newCfg, err := config.LoadGateway(cfgPath)
	if err != nil {
		return nil, err
	}
	prior, err := loadGatewayStateLocked(gwStatePath)
	if err != nil {
		return nil, fmt.Errorf("load gateway state %s: %w", gwStatePath, err)
	}
	freshState := hydrateGatewayState(newCfg, tokensPath)
	if prior != nil {
		mergeGatewayState(freshState, prior, newCfg)
	}
	if enrollSrv != nil {
		enrollSrv.SyncState(freshState)
	}
	inst.Creds.Replace(newCfg)
	return inst.Sessions.Revoke(inst.Creds), nil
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
