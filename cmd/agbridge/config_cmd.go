package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/spf13/cobra"

	"github.com/pw0rld/agbridge/internal/auth"
	"github.com/pw0rld/agbridge/internal/e2e"
	"github.com/pw0rld/agbridge/internal/state"
)

// newConfigCmd is the `agbridge config …` parent with show, use, and allow-bridge.
func newConfigCmd() *cobra.Command {
	parent := &cobra.Command{
		Use:   "config",
		Short: "Inspect and manage local state",
	}
	parent.AddCommand(newConfigShowCmd())
	parent.AddCommand(newConfigUseCmd())
	parent.AddCommand(newConfigAllowBridgeCmd())
	return parent
}

func newConfigShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Print state.json configuration with api_key redacted",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			path := stateJSONPath(g.stateDir)
			if bs, err := state.LoadBridge(path); err == nil {
				redactedKey := redact(bs.APIKey)
				known := bs.KnownDaemons
				if known == nil {
					known = map[string]state.DaemonRef{}
				}
				workDirs := bs.WorkingDirs
				if workDirs == nil {
					workDirs = map[string]string{}
				}
				if g.json {
					printJSON(cmd.OutOrStdout(), map[string]any{
						"role":                   "bridge",
						"version":                bs.Version,
						"device_id":              bs.DeviceID,
						"agent_name":             bs.AgentName,
						"api_key":                redactedKey,
						"gateway":                bs.Gateway,
						"bridge_static_key_path": bs.BridgeStaticKeyPath,
						"e2e_mode":               bs.E2EMode,
						"default_target":         bs.DefaultTarget,
						"known_daemons":          known,
						"working_dirs":           workDirs,
						"enrolled_at":            bs.EnrolledAt,
					})
					return nil
				}
				names := make([]string, 0, len(known))
				for n := range known {
					names = append(names, n)
				}
				sort.Strings(names)
				tlsMode, _ := auth.NormalizeGatewayTLSMode(bs.Gateway.TLSMode)
				out := cmd.OutOrStdout()
				fmt.Fprintf(out, "role:                   bridge\n")
				fmt.Fprintf(out, "device_id:              %s\n", bs.DeviceID)
				fmt.Fprintf(out, "agent_name:             %s\n", bs.AgentName)
				fmt.Fprintf(out, "api_key:                %s\n", redactedKey)
				fmt.Fprintf(out, "gateway:                %s\n", bs.Gateway.URL)
				fmt.Fprintf(out, "tls_mode:               %s\n", tlsMode)
				if bs.Gateway.CertPin != "" {
					fmt.Fprintf(out, "cert_pin:               %s\n", bs.Gateway.CertPin)
				}
				fmt.Fprintf(out, "e2e_mode:               %s\n", bs.E2EMode)
				fmt.Fprintf(out, "bridge_static_key_path: %s\n", bs.BridgeStaticKeyPath)
				fmt.Fprintf(out, "default_target:         %s\n", bs.DefaultTarget)
				fmt.Fprintf(out, "known_daemons:          %v\n", names)
				fmt.Fprintf(out, "enrolled_at:            %s\n", bs.EnrolledAt.UTC().Format(time.RFC3339))
				return nil
			}

			ds, err := state.LoadDaemon(path)
			if err != nil {
				return cliError("state_unreadable", fmt.Sprintf("no usable bridge/daemon state at %s: %v", path, err), false)
			}
			redactedKey := redact(ds.APIKey)
			envAllowlist := ds.EnvAllowlist
			if envAllowlist == nil {
				envAllowlist = []string{}
			}
			forbiddenPorts := ds.ForbiddenPorts
			if forbiddenPorts == nil {
				forbiddenPorts = []int{}
			}
			allowedPubs := ds.AllowedBridgePubkeys
			if allowedPubs == nil {
				allowedPubs = []string{}
			}
			if g.json {
				printJSON(cmd.OutOrStdout(), map[string]any{
					"role":                   "daemon",
					"version":                ds.Version,
					"device_id":              ds.DeviceID,
					"daemon_name":            ds.DaemonName,
					"api_key":                redactedKey,
					"gateway":                ds.Gateway,
					"noise_static_key_path":  ds.NoiseStaticKeyPath,
					"e2e_mode":               ds.E2EMode,
					"exec_enabled":           ds.ExecEnabled,
					"default_working_dir":    ds.DefaultWorkingDir,
					"env_allowlist":          envAllowlist,
					"forbidden_ports":        forbiddenPorts,
					"allowed_bridge_pubkeys": allowedPubs,
					"enrolled_at":            ds.EnrolledAt,
				})
				return nil
			}
			tlsMode, _ := auth.NormalizeGatewayTLSMode(ds.Gateway.TLSMode)
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "role:                   daemon\n")
			fmt.Fprintf(out, "device_id:              %s\n", ds.DeviceID)
			fmt.Fprintf(out, "daemon_name:            %s\n", ds.DaemonName)
			fmt.Fprintf(out, "api_key:                %s\n", redactedKey)
			fmt.Fprintf(out, "gateway:                %s\n", ds.Gateway.URL)
			fmt.Fprintf(out, "tls_mode:               %s\n", tlsMode)
			if ds.Gateway.CertPin != "" {
				fmt.Fprintf(out, "cert_pin:               %s\n", ds.Gateway.CertPin)
			}
			fmt.Fprintf(out, "e2e_mode:               %s\n", ds.E2EMode)
			fmt.Fprintf(out, "exec_enabled:           %v\n", ds.ExecEnabled)
			fmt.Fprintf(out, "default_working_dir:    %s\n", ds.DefaultWorkingDir)
			fmt.Fprintf(out, "env_allowlist:          %v\n", envAllowlist)
			fmt.Fprintf(out, "forbidden_ports:        %v\n", forbiddenPorts)
			fmt.Fprintf(out, "noise_static_key_path:  %s\n", ds.NoiseStaticKeyPath)
			fmt.Fprintf(out, "allowed_bridge_pubkeys: %v\n", allowedPubs)
			fmt.Fprintf(out, "enrolled_at:            %s\n", ds.EnrolledAt.UTC().Format(time.RFC3339))
			return nil
		},
	}
}

func newConfigAllowBridgeCmd() *cobra.Command {
	var strict bool
	cmd := &cobra.Command{
		Use:   "allow-bridge <pubkey>",
		Short: "Add an X25519 bridge public key to the daemon's allowlist",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pubBytes, err := e2e.PubFromBase64(args[0])
			if err != nil {
				return cliError("bad_payload", fmt.Sprintf("invalid bridge pubkey: %v", err), false)
			}
			canonicalPub := base64.StdEncoding.EncodeToString(pubBytes)

			path := stateJSONPath(g.stateDir)
			var snapshot state.DaemonState
			added := false

			err = state.UpdateDaemon(path, func(ds *state.DaemonState) error {
				exists := false
				for _, existing := range ds.AllowedBridgePubkeys {
					if existingBytes, decErr := e2e.PubFromBase64(existing); decErr == nil && bytes.Equal(existingBytes, pubBytes) {
						exists = true
						break
					}
					if existing == canonicalPub {
						exists = true
						break
					}
				}
				if !exists {
					ds.AllowedBridgePubkeys = append(ds.AllowedBridgePubkeys, canonicalPub)
					added = true
				}
				if strict {
					ds.E2EMode = "required"
				}
				if err := ds.Validate(); err != nil {
					return cliError("bad_config", err.Error(), false)
				}
				snapshot = *ds
				return nil
			})
			if err != nil {
				var typed commandError
				if errors.As(err, &typed) {
					return err
				}
				return cliError("state_update_failed", err.Error(), false)
			}

			allowed := snapshot.AllowedBridgePubkeys
			if allowed == nil {
				allowed = []string{}
			}
			if g.json {
				printJSON(cmd.OutOrStdout(), map[string]any{
					"daemon_name":            snapshot.DaemonName,
					"e2e_mode":               snapshot.E2EMode,
					"pubkey":                 canonicalPub,
					"added":                  added,
					"allowed_bridge_pubkeys": allowed,
				})
				return nil
			}
			fmt.Fprintf(cmd.OutOrStdout(), "daemon_name:            %s\n", snapshot.DaemonName)
			fmt.Fprintf(cmd.OutOrStdout(), "e2e_mode:               %s\n", snapshot.E2EMode)
			fmt.Fprintf(cmd.OutOrStdout(), "added:                  %v\n", added)
			fmt.Fprintf(cmd.OutOrStdout(), "allowed_bridge_pubkeys: %v\n", allowed)
			return nil
		},
	}
	cmd.Flags().BoolVar(&strict, "strict", false, "also upgrade daemon e2e_mode to required")
	return cmd
}

func redact(s string) string {
	if len(s) < 10 {
		return "***"
	}
	return s[:6] + "…" + s[len(s)-4:]
}
