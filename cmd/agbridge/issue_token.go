package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/pw0rld/agbridge/internal/auth"
	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/e2e"
	"github.com/pw0rld/agbridge/internal/gateway"
)

// newIssueTokenCmd implements `agbridge issue-token`. Gateway operators
// run this to mint a one-shot enrollment token, which they then send
// to the device operator as a paste-command.
func newIssueTokenCmd() *cobra.Command {
	var (
		cfgPath              string
		role                 string
		name                 string
		targets              []string
		tlsMode              string
		execEnabled          bool
		strict               bool
		envAllowlist         []string
		allowedBridgePubkeys []string
		defaultWorkingDir    string
		forbiddenPorts       []int
		ttlMinutes           int
	)
	cmd := &cobra.Command{
		Use:   "issue-token",
		Short: "Issue a one-shot enrollment token for a bridge or daemon",
		Long: `issue-token mints a short-lived (default 15min, one-time-use) token
that a device operator pastes alongside agbridge enroll. For daemon
tokens, --strict, --allowed-bridge-pubkey, --env-allowlist,
--default-working-dir, and --forbidden-ports are baked into the token;
the daemon receives them from the gateway at enroll time and cannot
widen the policy on its end.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if role != "bridge" && role != "daemon" {
				return fmt.Errorf("--role must be bridge or daemon")
			}
			if name == "" {
				return fmt.Errorf("--name required")
			}
			if role == "bridge" && len(targets) == 0 {
				return fmt.Errorf("--target required for bridge tokens")
			}
			normTLSMode, err := auth.NormalizeGatewayTLSMode(tlsMode)
			if err != nil {
				return err
			}

			cfg, err := config.LoadGateway(cfgPath)
			if err != nil {
				return err
			}

			ttl := time.Duration(ttlMinutes) * time.Minute
			if ttl <= 0 {
				ttl = 15 * time.Minute
			}
			req := gateway.TokenRequest{Role: role, Name: name, Targets: targets, TTL: ttl}
			if role == "daemon" {
				for i, p := range forbiddenPorts {
					if p < 1 || p > 65535 {
						return fmt.Errorf("invalid --forbidden-ports[%d]=%d: must be in 1..65535", i, p)
					}
				}
				for i, pub := range allowedBridgePubkeys {
					if _, err := e2e.PubFromBase64(pub); err != nil {
						return fmt.Errorf("invalid --allowed-bridge-pubkey[%d]: %w", i, err)
					}
				}
				effectiveStrict := strict || len(allowedBridgePubkeys) > 0
				if effectiveStrict && len(allowedBridgePubkeys) == 0 {
					return fmt.Errorf("--strict requires at least one --allowed-bridge-pubkey (e2e_mode=required refuses an empty bridge allowlist)")
				}
				if !effectiveStrict {
					if execEnabled {
						fmt.Fprintln(cmd.ErrOrStderr(), "[SECURITY WARNING] Issuing daemon token with --exec-enabled and e2e_mode=optional (no --allowed-bridge-pubkey). Any gateway-authenticated bridge can execute commands on this daemon. Pass --strict --allowed-bridge-pubkey <pubkey> now, or pin the bridge later with 'agbridge config allow-bridge'.")
					} else {
						fmt.Fprintln(cmd.ErrOrStderr(), "[SECURITY WARNING] Issuing daemon token with e2e_mode=optional (no --allowed-bridge-pubkey). Pass --strict --allowed-bridge-pubkey <pubkey> or run 'agbridge config allow-bridge' after bridge enrollment to enforce strict E2E ACL.")
					}
				}
				req.Policy = &gateway.DaemonPolicy{
					ExecEnabled:          execEnabled,
					EnvAllowlist:         envAllowlist,
					ForbiddenPorts:       forbiddenPorts,
					AllowedBridgePubkeys: allowedBridgePubkeys,
					DefaultWorkingDir:    defaultWorkingDir,
					Strict:               effectiveStrict,
				}
			}

			tokensPath := filepath.Join(filepath.Dir(cfgPath), "tokens.json")
			store, err := gateway.NewTokenStore(tokensPath)
			if err != nil {
				return err
			}
			tok, err := store.Issue(req)
			if err != nil {
				return err
			}

			publicURL := cfg.PublicURL
			if publicURL == "" {
				publicURL = "wss://" + cfg.Listen + "/"
			}
			paste := pasteCommand(publicURL, tok.Token, normTLSMode)

			if g.json {
				printJSON(cmd.OutOrStdout(), map[string]any{
					"token":         tok.Token,
					"gateway":       publicURL,
					"tls_mode":      normTLSMode,
					"expires_at":    tok.ExpiresAt,
					"role":          role,
					"name":          name,
					"paste_command": paste,
				})
				return nil
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Token issued for %s role=%s (expires %s)\n\n",
				name, role, tok.ExpiresAt.Format(time.RFC3339))
			fmt.Fprintf(cmd.OutOrStdout(), "Paste on the %s machine:\n\n  %s\n\n",
				role, strings.TrimSpace(paste))
			return nil
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "", "path to gateway YAML")
	_ = cmd.MarkFlagRequired("config")
	cmd.Flags().StringVar(&role, "role", "", "bridge or daemon")
	cmd.Flags().StringVar(&name, "name", "", "device name (unique within tenant)")
	cmd.Flags().StringArrayVar(&targets, "target", nil, "target daemon name for a bridge token (repeatable for multi-target)")
	cmd.Flags().StringVar(&tlsMode, "tls-mode", "pin", "gateway TLS mode for paste_command: pin or webpki")
	cmd.Flags().BoolVar(&execEnabled, "exec-enabled", false, "daemon-only: allow the daemon to run exec/bg-exec (default off)")
	cmd.Flags().BoolVar(&strict, "strict", false, "daemon-only: enforce e2e_mode=required (requires --allowed-bridge-pubkey)")
	cmd.Flags().StringSliceVar(&envAllowlist, "env-allowlist", nil, "daemon-only: environment variable names allowed in exec (repeatable)")
	cmd.Flags().StringSliceVar(&allowedBridgePubkeys, "allowed-bridge-pubkey", nil, "daemon-only: base64 X25519 bridge public key allowed to connect (repeatable; enables --strict)")
	cmd.Flags().StringVar(&defaultWorkingDir, "default-working-dir", "",
		"daemon-only: AI working directory the daemon advertises (default: daemon user home)")
	cmd.Flags().IntSliceVar(&forbiddenPorts, "forbidden-ports", nil, "daemon-only: TCP ports port_forward refuses (repeatable)")
	cmd.Flags().IntVar(&ttlMinutes, "ttl", 15, "token TTL in minutes")
	return cmd
}

func pasteCommand(publicURL, tok, tlsMode string) string {
	cmd := fmt.Sprintf(
		`curl -sSL https://github.com/pw0rld/agbridge/raw/main/scripts/install.sh | bash && "$HOME/bin/agbridge" enroll --gateway %s --token %s`,
		publicURL, tok,
	)
	if tlsMode == auth.GatewayTLSModeWebPKI {
		cmd += " --tls-mode webpki"
	}
	return cmd
}
