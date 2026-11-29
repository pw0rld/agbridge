package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/pw0rld/agbridge/internal/auth"
	"github.com/pw0rld/agbridge/internal/state"
)

type doctorOutcome struct {
	Schema  int          `json:"_schema"`
	OK      bool         `json:"ok"`
	Role    string       `json:"role"`
	Gateway string       `json:"gateway"`
	TLSMode string       `json:"tls_mode"`
	Stage   string       `json:"stage,omitempty"`
	Error   string       `json:"error,omitempty"`
	Steps   []enrollStep `json:"steps"`
}

// newDoctorCmd runs a 5-stage connectivity probe (DNS / TCP / TLS / pin /
// HTTP reachability) using whatever gateway URL is pinned in state.json.
// Does NOT exchange tokens; safe to run on an already-enrolled device.
func newDoctorCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Probe gateway connectivity from current state",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := stateJSONPath(g.stateDir)
			var role, gwURL, pinned, tlsMode string
			if bs, err := state.LoadBridge(path); err == nil {
				role = "bridge"
				gwURL = bs.Gateway.URL
				pinned = bs.Gateway.CertPin
				tlsMode = bs.Gateway.TLSMode
			} else if ds, err := state.LoadDaemon(path); err == nil {
				role = "daemon"
				gwURL = ds.Gateway.URL
				pinned = ds.Gateway.CertPin
				tlsMode = ds.Gateway.TLSMode
			} else {
				return cliError("state_unreadable", fmt.Sprintf("no usable state at %s: %v", path, err), false)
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

			return runDoctor(ctx, role, gwURL, pinned, tlsMode, g.json, cmd.ErrOrStderr(), cmd.OutOrStdout())
		},
	}
}

func doctorProbe(ctx context.Context, gwURL, expectedPin, tlsMode string, w io.Writer) error {
	return runDoctor(ctx, "bridge", gwURL, expectedPin, tlsMode, false, w, io.Discard)
}

func runDoctor(ctx context.Context, role, gwURL, expectedPin, rawTLSMode string, emitJSON bool, stderr, stdout io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultCLITimeout)
		defer cancel()
	}

	tlsMode, normErr := auth.NormalizeGatewayTLSMode(rawTLSMode)
	displayMode := tlsMode
	if displayMode == "" {
		displayMode = rawTLSMode
	}

	outcome := doctorOutcome{
		Schema:  schemaVersion,
		Role:    role,
		Gateway: gwURL,
		TLSMode: displayMode,
		Steps:   []enrollStep{},
	}

	report := func(stage string, ok bool, msg string, dur time.Duration) {
		outcome.Steps = append(outcome.Steps, enrollStep{
			Stage:     stage,
			OK:        ok,
			Message:   msg,
			ElapsedMs: int(dur / time.Millisecond),
		})
		if !emitJSON {
			mark := "✓"
			if !ok {
				mark = "✗"
			}
			fmt.Fprintf(stderr, "  [%s] %-20s %s\n", mark, stage, dur.Round(time.Millisecond))
			if msg != "" {
				fmt.Fprintf(stderr, "        %s\n", msg)
			}
		}
	}

	fail := func(stage string, err error) error {
		outcome.OK = false
		outcome.Stage = stage
		outcome.Error = err.Error()
		wrapped := cliError(stage, fmt.Sprintf("%s: %v", stage, err), false)
		if emitJSON {
			_ = json.NewEncoder(stdout).Encode(outcome)
			return markAlreadyReported(wrapped)
		}
		return wrapped
	}

	if normErr != nil {
		return fail("tls_mode", normErr)
	}

	ep, err := parseGatewayEndpoint(gwURL)
	if err != nil {
		return fail("url_parse", err)
	}

	if _, failedStage, err := probeGatewayHTTPS(ctx, ep, tlsMode, expectedPin, report); err != nil {
		return fail(failedStage, err)
	}

	outcome.OK = true
	if emitJSON {
		return json.NewEncoder(stdout).Encode(outcome)
	}
	fmt.Fprintln(stderr, "\nAll probes passed.")
	return nil
}
