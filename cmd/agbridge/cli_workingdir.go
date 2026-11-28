package main

import (
	"context"
	"encoding/json"
	"errors"
	"path"

	"github.com/pw0rld/agbridge/internal/cliclient"
	"github.com/pw0rld/agbridge/internal/state"
)

// resolveRemotePath maps a user-supplied path argument onto the daemon
// filesystem, relative to the CLI's working directory. This is a soft
// base, not a fence: absolute paths and ".." pass straight through.
// Remote paths are POSIX, so we use path (not filepath).
func resolveRemotePath(cwd, arg string) string {
	if arg == "" {
		return cwd
	}
	if path.IsAbs(arg) {
		return path.Clean(arg)
	}
	return path.Clean(path.Join(cwd, arg))
}

// ensureWorkingDir uses the selected daemon's saved directory or fetches
// its advertised default on first use.
func ensureWorkingDir(ctx context.Context, opts cliclient.Options) (string, error) {
	p := stateJSONPath(g.stateDir)
	st, err := state.LoadBridge(p)
	if err != nil {
		return "", cliError("state_unreadable", err.Error(), false)
	}
	if err := validateWorkingDirTarget(st, opts); err != nil {
		return "", err
	}
	if dir := st.WorkingDirectory(opts.Target); dir != "" {
		return dir, nil
	}
	dir, err := fetchDefaultWorkingDir(ctx, opts)
	if err != nil {
		return "", err
	}
	if dir == "" {
		dir = "/"
	}
	err = updateWorkingDir(opts, func(latest *state.BridgeState) {
		// Prefer a directory saved by a concurrent cd while the lookup
		// was in flight. Apply the fetched default only once.
		if saved := latest.WorkingDirectory(opts.Target); saved != "" {
			dir = saved
			return
		}
		latest.SetWorkingDirectory(opts.Target, dir)
	})
	if err != nil {
		return "", err
	}
	return dir, nil
}

// resolveArg resolves a user-supplied path argument against the working
// directory. Absolute args need no cwd, so it skips the daemon round-trip
// (and the state.json dependency) entirely; relative or empty args fetch
// cwd via ensureWorkingDir first.
func resolveArg(ctx context.Context, opts cliclient.Options, arg string) (string, error) {
	if arg != "" && path.IsAbs(arg) {
		return path.Clean(arg), nil
	}
	cwd, err := ensureWorkingDir(ctx, opts)
	if err != nil {
		return "", err
	}
	return resolveRemotePath(cwd, arg), nil
}

func setWorkingDir(opts cliclient.Options, dir string) error {
	return updateWorkingDir(opts, func(st *state.BridgeState) {
		st.SetWorkingDirectory(opts.Target, dir)
	})
}

func updateWorkingDir(opts cliclient.Options, update func(*state.BridgeState)) error {
	err := state.UpdateBridge(stateJSONPath(g.stateDir), func(st *state.BridgeState) error {
		if err := validateWorkingDirTarget(st, opts); err != nil {
			return err
		}
		update(st)
		return nil
	})
	if err != nil {
		var typed commandError
		if errors.As(err, &typed) {
			return err
		}
		return cliError("state_unwritable", err.Error(), false)
	}
	return nil
}

func validateWorkingDirTarget(st *state.BridgeState, opts cliclient.Options) error {
	rec, exists := st.KnownDaemons[opts.Target]
	if !exists || st.APIKey != opts.APIKey || st.Gateway.URL != opts.GatewayURL ||
		(opts.DaemonPubkey != "" && rec.Pubkey != opts.DaemonPubkey) {
		return cliError("state_changed", "target enrollment changed during the call", false)
	}
	return nil
}

// fetchDefaultWorkingDir does one capabilities round-trip and returns the
// daemon's advertised default_working_dir.
func fetchDefaultWorkingDir(ctx context.Context, opts cliclient.Options) (string, error) {
	res, err := cliclient.Invoke(ctx, opts, func(ctx context.Context, c *cliclient.Client) (any, error) {
		return c.Router().CapabilitiesHandler(ctx, json.RawMessage("{}"))
	})
	if err != nil {
		return "", callError(err, true)
	}
	rmap, ok := res.(map[string]any)
	if !ok {
		return "", cliError("protocol_error", "capabilities: unexpected response shape", false)
	}
	if isErr, _ := rmap["isError"].(bool); isErr {
		return "", toolResultError(rmap, true)
	}
	caps, ok := extractCapabilities(rmap)
	if !ok {
		return "", cliError("protocol_error", "capabilities: missing snapshot", false)
	}
	return caps.DefaultWorkingDir, nil
}
