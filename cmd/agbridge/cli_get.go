package main

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/pw0rld/agbridge/internal/cliclient"
)

// newGetCmd downloads a file from the daemon via DownloadHandler.
// Uses dest_path streaming: the cliclient writes chunks straight to
// the bridge-local file as they arrive, so multi-GiB downloads don't
// buffer everything in memory.
func newGetCmd() *cobra.Command {
	var progress bool
	cmd := &cobra.Command{
		Use:   "get <remote> <local>",
		Short: "Download a file from the daemon",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts, err := loadOpts()
			if err != nil {
				return err
			}
			return runGet(cmd, args[0], args[1], opts)
		},
	}
	// TODO(v0.0.3): wire --progress to a byte counter on stderr.
	cmd.Flags().BoolVar(&progress, "progress", false, "(placeholder) show byte counter on stderr")
	return cmd
}

// runGet is the testable inner body.
func runGet(cmd *cobra.Command, remotePath, localPath string, opts cliclient.Options) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), g.timeout)
	defer cancel()

	resolved, err := resolveArg(ctx, opts, remotePath)
	if err != nil {
		return err
	}
	remotePath = resolved

	res, err := cliclient.Invoke(ctx, opts, func(ctx context.Context, c *cliclient.Client) (any, error) {
		argsJSON, _ := json.Marshal(map[string]any{
			"src_path":  remotePath,
			"dest_path": localPath,
		})
		return c.Router().DownloadHandler(ctx, argsJSON)
	})
	if err != nil {
		return callError(err, true)
	}
	rmap, ok := res.(map[string]any)
	if !ok {
		return cliError("protocol_error", fmt.Sprintf("unexpected handler shape: %T", res), false)
	}
	if isErr, _ := rmap["isError"].(bool); isErr {
		return toolResultError(rmap, true)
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
			"remote": remotePath,
			"local":  localPath,
			"size":   size,
			"sha256": sha,
		})
		return nil
	}
	fmt.Fprintf(cmd.OutOrStdout(), "downloaded %d bytes to %s (sha256=%s)\n", size, localPath, sha)
	return nil
}
