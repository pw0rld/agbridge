//go:build !windows

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/pw0rld/agbridge/internal/config"
	"github.com/pw0rld/agbridge/internal/daemon"
	"github.com/pw0rld/agbridge/internal/sandbox"
)

func newDaemonCmd() *cobra.Command {
	var cfgPath string
	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "Run the agent-side daemon",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := sandbox.RefuseRoot(); err != nil {
				return err
			}
			cfg, err := loadDaemonConfig(cfgPath, g.stateDir)
			if err != nil {
				return err
			}
			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			ctx, cancel := signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
			defer cancel()

			return daemon.Run(ctx, cfg, daemon.Options{
				Version: agbridgeVersion,
				Stderr:  cmd.ErrOrStderr(),
			})
		},
	}
	cmd.Flags().StringVar(&cfgPath, "config", "", "path to daemon YAML config (legacy)")
	return cmd
}

// loadDaemonConfig loads stateDir/state.json when --state-dir is set, legacy
// --config YAML when --config is set, or ~/.config/agbridge/state.json by
// default when neither flag is supplied.
func loadDaemonConfig(cfgPath, stateDir string) (*config.DaemonConfig, error) {
	return daemon.LoadConfig(cfgPath, stateDir, defaultStateDir())
}
