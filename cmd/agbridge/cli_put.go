package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/pw0rld/agbridge/internal/cliclient"
)

// newPutCmd uploads a local file to the daemon via UploadHandler.
// Uses source=local_path (F9.3) so the bridge reads the file off its
// own disk and streams 1 MiB chunks — no inline base64, no extra
// memory pressure on either side. Daemon writes atomically.
func newPutCmd() *cobra.Command {
	var modeStr string
	var progress bool
	cmd := &cobra.Command{
		Use:   "put <local> <remote>",
		Short: "Upload a local file to the daemon",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts, err := loadOpts()
			if err != nil {
				return err
			}
			mode, err := parseMode(modeStr)
			if err != nil {
				return cliError("bad_payload", err.Error(), false)
			}
			return runPut(cmd, args[0], args[1], mode, opts)
		},
	}
	cmd.Flags().StringVar(&modeStr, "mode", "", "file mode in octal; default preserves the existing mode or uses 0644 for a new file")
	// TODO(v0.0.3): wire --progress to a byte counter on stderr.
	cmd.Flags().BoolVar(&progress, "progress", false, "(placeholder) show byte counter on stderr")
	return cmd
}

// parseMode accepts "0644", "644", "0", or "" and returns the parsed
// octal mode. Empty or "0" requests the daemon's mode policy.
func parseMode(s string) (uint32, error) {
	if s == "" || s == "0" {
		return 0, nil
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil {
		return 0, fmt.Errorf("--mode %q: %w", s, err)
	}
	return uint32(v), nil
}

// runPut is the testable inner body.
func runPut(cmd *cobra.Command, localPath, remotePath string, mode uint32, opts cliclient.Options) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), g.timeout)
	defer cancel()

	resolved, err := resolveArg(ctx, opts, remotePath)
	if err != nil {
		return err
	}
	remotePath = resolved

	res, err := cliclient.Invoke(ctx, opts, func(ctx context.Context, c *cliclient.Client) (any, error) {
		argsMap := map[string]any{
			"source":     "local_path",
			"dest_path":  remotePath,
			"local_path": localPath,
		}
		if mode != 0 {
			argsMap["mode"] = mode
		} else if !cmd.Flags().Changed("mode") {
			argsMap["create_mode"] = 0o644
		}
		argsJSON, _ := json.Marshal(argsMap)
		return c.Router().UploadHandler(ctx, argsJSON)
	})
	if err != nil {
		return callError(err, false)
	}
	rmap, ok := res.(map[string]any)
	if !ok {
		return cliError("protocol_error", fmt.Sprintf("unexpected handler shape: %T", res), false)
	}
	if isErr, _ := rmap["isError"].(bool); isErr {
		return toolResultError(rmap, false)
	}

	meta, _ := rmap["_meta"].(map[string]any)
	var size int64
	if s, ok := meta["size"].(int64); ok {
		size = s
	} else if s, ok := meta["size"].(float64); ok {
		size = int64(s)
	}
	sha, _ := meta["sha256"].(string)

	if g.json {
		printJSON(cmd.OutOrStdout(), map[string]any{
			"local":  localPath,
			"remote": remotePath,
			"size":   size,
			"sha256": sha,
		})
		return nil
	}
	fmt.Fprintf(cmd.OutOrStdout(), "uploaded %d bytes to %s (sha256=%s)\n", size, remotePath, sha)
	return nil
}
