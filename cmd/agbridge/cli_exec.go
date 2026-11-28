package main

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/pw0rld/agbridge/internal/cliclient"
	"github.com/pw0rld/agbridge/internal/execproto"
)

// newExecCmd runs a command remotely on the daemon via Client.Exec.
// Use `--` to separate agbridge flags from the remote command and its
// own flags. Without `--`, the first positional is treated as the
// remote cmd and any subsequent positionals as its args (cobra still
// parses leading flags before the first positional).
//
// Default output: pass-through. Remote stdout → local stdout, remote
// stderr → local stderr. Local exit is always 0 when the call itself
// succeeded — the remote exit code is only surfaced via --json, so
// AI callers can branch on it without conflating transport failures
// with subprocess failures.
func newExecCmd() *cobra.Command {
	var cwd string
	var envArr []string
	var execTimeout int
	cmd := &cobra.Command{
		Use:   "exec [flags] -- <cmd> [args...]",
		Short: "Run a command on the daemon",
		Long: `Run a single non-interactive command on the target daemon.
Use -- to separate agbridge flags from the remote command and its arguments.

Exit status contract:
  agbridge exec exits 0 locally whenever remote transport and execution
  complete — it does NOT propagate a non-zero remote process exit code into
  the local exit status. Callers that need to check whether the remote command
  exited 0 MUST pass --json and inspect the "exitcode" field.

Environment variables passed via --env KEY=VALUE are filtered against the
daemon's env_allowlist; ignored variable names are reported on stderr (or in
"dropped_env" under --json).`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts, err := loadOpts()
			if err != nil {
				return err
			}
			remote, err := splitExecArgs(cmd, args)
			if err != nil {
				return cliError("bad_payload", err.Error(), false)
			}
			envMap, err := parseEnvPairs(envArr)
			if err != nil {
				return cliError("bad_payload", err.Error(), false)
			}
			return runExec(cmd, remote, cwd, envMap, execTimeout, opts)
		},
	}
	cmd.Flags().StringVar(&cwd, "cwd", "", "daemon working directory")
	cmd.Flags().StringArrayVar(&envArr, "env", nil, "KEY=VALUE env var (repeatable)")
	cmd.Flags().IntVar(&execTimeout, "exec-timeout", 60000, "subprocess timeout in ms")
	return cmd
}

// splitExecArgs locates the `--` boundary and returns the remote
// command + its args. If `--` is absent, all positionals are treated
// as the remote command — this keeps `agbridge exec /bin/echo ok`
// working without forcing every caller to remember the separator.
func splitExecArgs(cmd *cobra.Command, args []string) ([]string, error) {
	sep := cmd.ArgsLenAtDash()
	var remote []string
	if sep < 0 {
		remote = args
	} else {
		remote = args[sep:]
	}
	if len(remote) == 0 {
		return nil, fmt.Errorf("missing remote command (use `agbridge exec -- <cmd> [args...]`)")
	}
	return remote, nil
}

// parseEnvPairs turns the repeated --env KEY=VALUE flag values into a
// map. Each entry must contain at least one '=' separator; empty
// values are allowed (KEY=), but bare KEY is rejected so the user
// doesn't accidentally leak host env on the daemon side.
func parseEnvPairs(pairs []string) (map[string]string, error) {
	if len(pairs) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(pairs))
	for _, p := range pairs {
		idx := strings.IndexByte(p, '=')
		if idx <= 0 {
			return nil, fmt.Errorf("--env %q: expected KEY=VALUE", p)
		}
		out[p[:idx]] = p[idx+1:]
	}
	return out, nil
}

func execCallTimeout(cmd *cobra.Command, timeoutMs int) time.Duration {
	// An explicit transport deadline applies to the whole call, including
	// connection setup and any default working-directory lookup.
	if cmd.Flags().Changed("timeout") || g.timeout != defaultCLITimeout {
		return g.timeout
	}
	const connectionMargin = 10 * time.Second
	execTimeout := (execproto.ExecRequest{TimeoutMs: timeoutMs}).Timeout()
	if execTimeout > time.Duration(math.MaxInt64)-connectionMargin {
		return time.Duration(math.MaxInt64)
	}
	return max(defaultCLITimeout, execTimeout+connectionMargin)
}

// runExec is the testable inner body. Tests inject opts.TLSConfig via
// env.newCLIOpts().
func runExec(cmd *cobra.Command, remote []string, cwd string, env map[string]string, timeoutMs int, opts cliclient.Options) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), execCallTimeout(cmd, timeoutMs))
	defer cancel()

	cwd, err := resolveArg(ctx, opts, cwd)
	if err != nil {
		return err
	}

	res, err := cliclient.Invoke(ctx, opts, func(ctx context.Context, c *cliclient.Client) (cliclient.ExecResult, error) {
		return c.Exec(ctx, cliclient.ExecRequest{
			Cmd:       remote[0],
			Args:      remote[1:],
			Cwd:       cwd,
			Env:       env,
			TimeoutMs: timeoutMs,
		})
	})
	if err != nil {
		return callError(err, false)
	}

	if g.json {
		out := map[string]any{
			"stdout":      string(res.Stdout),
			"stderr":      string(res.Stderr),
			"exitcode":    res.ExitCode,
			"duration_ms": res.DurationMs,
			"truncated":   res.Truncated,
		}
		if len(res.DroppedEnv) > 0 {
			out["dropped_env"] = res.DroppedEnv
		}
		printJSON(cmd.OutOrStdout(), out)
		return nil
	}

	// Pass-through: stdout → cmd stdout, stderr → cmd stderr. We do
	// NOT propagate the remote exitcode into the local exit status —
	// callers that care should use --json.
	if len(res.Stdout) > 0 {
		_, _ = cmd.OutOrStdout().Write(res.Stdout)
	}
	stderrNeedsNewline := false
	if len(res.Stderr) > 0 {
		_, _ = cmd.ErrOrStderr().Write(res.Stderr)
		stderrNeedsNewline = !bytes.HasSuffix(res.Stderr, []byte("\n"))
	}
	if len(res.DroppedEnv) > 0 {
		if stderrNeedsNewline {
			fmt.Fprintln(cmd.ErrOrStderr())
			stderrNeedsNewline = false
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "agbridge: warning: ignored non-allowlisted --env variable(s): %s\n", strings.Join(res.DroppedEnv, ", "))
	}
	if res.Truncated {
		if stderrNeedsNewline {
			fmt.Fprintln(cmd.ErrOrStderr())
		}
		fmt.Fprintln(cmd.ErrOrStderr(), "agbridge: remote command output was truncated")
	}
	return nil
}
