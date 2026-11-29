package main

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/pw0rld/agbridge/internal/capabilities"
	"github.com/pw0rld/agbridge/internal/cliclient"
)

// newCapsCmd asks the daemon for its execution policy, default
// working directory, and operational limits.
func newCapsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "caps",
		Short: "Show daemon capabilities",
		RunE: func(cmd *cobra.Command, args []string) error {
			opts, err := loadOpts()
			if err != nil {
				return err
			}
			return runCaps(cmd, opts)
		},
	}
}

// runCaps is the testable inner body. Accepts the resolved opts so
// fixture tests can inject TLSConfig directly.
func runCaps(cmd *cobra.Command, opts cliclient.Options) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), g.timeout)
	defer cancel()

	caps, err := cliclient.Invoke(ctx, opts, func(ctx context.Context, c *cliclient.Client) (capabilities.Capabilities, error) {
		return c.Capabilities(ctx)
	})
	if err != nil {
		return callError(err, true)
	}
	envAllowlist := caps.EnvAllowlist
	if envAllowlist == nil {
		envAllowlist = []string{}
	}
	forbiddenPorts := caps.ForbiddenPorts
	if forbiddenPorts == nil {
		forbiddenPorts = []int{}
	}
	if g.json {
		printJSON(cmd.OutOrStdout(), map[string]any{
			"target":              opts.Target,
			"daemon_name":         caps.DaemonName,
			"daemon_hostname":     caps.DaemonHostname,
			"agbridge_version":    caps.AgbridgeVersion,
			"exec_enabled":        caps.ExecEnabled,
			"default_working_dir": caps.DefaultWorkingDir,
			"env_allowlist":       envAllowlist,
			"forbidden_ports":     forbiddenPorts,
			"max_file_bytes":      caps.MaxFileBytes,
		})
		return nil
	}
	fmt.Fprintf(cmd.OutOrStdout(), "daemon_name:         %s\n", caps.DaemonName)
	fmt.Fprintf(cmd.OutOrStdout(), "daemon_hostname:     %s\n", caps.DaemonHostname)
	fmt.Fprintf(cmd.OutOrStdout(), "agbridge_version:    %s\n", caps.AgbridgeVersion)
	fmt.Fprintf(cmd.OutOrStdout(), "max_file_bytes:      %d\n", caps.MaxFileBytes)
	fmt.Fprintf(cmd.OutOrStdout(), "exec_enabled:        %v\n", caps.ExecEnabled)
	fmt.Fprintf(cmd.OutOrStdout(), "default_working_dir: %v\n", caps.DefaultWorkingDir)
	fmt.Fprintf(cmd.OutOrStdout(), "env_allowlist:       %v\n", envAllowlist)
	fmt.Fprintf(cmd.OutOrStdout(), "forbidden_ports:     %v\n", forbiddenPorts)
	return nil
}
