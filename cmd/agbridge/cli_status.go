package main

import (
	"context"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/pw0rld/agbridge/internal/cliclient"
)

// newStatusCmd dials the gateway with Hello{StatusOnly: true} to check
// bridge authentication, target daemon online/busy state, and latest pong
// age without contending on the daemon's exclusive session lease.
func newStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Check gateway connectivity and daemon status",
		RunE: func(cmd *cobra.Command, args []string) error {
			opts, err := loadOpts()
			if err != nil {
				return err
			}
			return runStatus(cmd, opts)
		},
	}
}

// runStatus is the testable inner body. Accepts the resolved opts so
// fixture tests can inject TLSConfig (env.newCLIOpts()) instead of
// dialing the production CertPin path.
func runStatus(cmd *cobra.Command, opts cliclient.Options) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), g.timeout)
	defer cancel()

	start := time.Now()
	res, err := cliclient.StatusProbe(ctx, opts)
	elapsed := time.Since(start)
	handshakeMs := float64(elapsed.Microseconds()) / 1000.0

	if err != nil {
		if g.json {
			printJSON(cmd.OutOrStdout(), map[string]any{
				"target":       opts.Target,
				"gateway":      opts.GatewayURL,
				"agent":        opts.AgentName,
				"version":      agbridgeVersion,
				"connection":   "failed",
				"online":       false,
				"handshake_ms": handshakeMs,
				"error":        err.Error(),
			})
		}
		return callError(err, true)
	}

	if g.json {
		printJSON(cmd.OutOrStdout(), map[string]any{
			"target":           opts.Target,
			"gateway":          opts.GatewayURL,
			"agent":            opts.AgentName,
			"version":          agbridgeVersion,
			"connection":       "ok",
			"online":           res.Online,
			"busy":             res.Busy,
			"last_pong_age_ms": res.LastPongAgeMs,
			"handshake_ms":     handshakeMs,
		})
		return nil
	}
	fmt.Fprintf(cmd.OutOrStdout(), "target:      %s\n", opts.Target)
	fmt.Fprintf(cmd.OutOrStdout(), "gateway:     %s\n", opts.GatewayURL)
	fmt.Fprintf(cmd.OutOrStdout(), "agent:       %s\n", opts.AgentName)
	fmt.Fprintf(cmd.OutOrStdout(), "version:     %s\n", agbridgeVersion)
	if res.Busy {
		fmt.Fprintf(cmd.OutOrStdout(), "connection:  ok (busy=true, handshake %.1f ms)\n", handshakeMs)
	} else {
		fmt.Fprintf(cmd.OutOrStdout(), "connection:  ok (handshake %.1f ms)\n", handshakeMs)
	}
	return nil
}
