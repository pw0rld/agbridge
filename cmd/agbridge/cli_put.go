package main

import (
	"context"
	"fmt"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/pw0rld/agbridge/internal/cliclient"
)

// newPutCmd uploads a local file to the daemon via Client.Upload.
// Uses source=local_path so the bridge reads the file off its own disk
// and streams 1 MiB chunks without buffering everything in memory.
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
	cmd.Flags().BoolVar(&progress, "progress", false, "show byte counter on stderr")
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

	progress, _ := cmd.Flags().GetBool("progress")
	if progress {
		ctx = cliclient.WithEmitter(ctx, newProgressEmitter(cmd.ErrOrStderr(), "upload"))
	}

	resolved, err := resolveArg(ctx, opts, remotePath)
	if err != nil {
		return err
	}
	remotePath = resolved

	var createMode uint32
	if mode == 0 && !cmd.Flags().Changed("mode") {
		createMode = 0o644
	}

	res, err := cliclient.Invoke(ctx, opts, func(ctx context.Context, c *cliclient.Client) (cliclient.TransferResult, error) {
		return c.Upload(ctx, cliclient.UploadRequest{
			Source:     "local_path",
			DestPath:   remotePath,
			LocalPath:  localPath,
			Mode:       mode,
			CreateMode: createMode,
		})
	})
	if err != nil {
		return callError(err, false)
	}

	if g.json {
		printJSON(cmd.OutOrStdout(), map[string]any{
			"local":  localPath,
			"remote": remotePath,
			"size":   res.Size,
			"sha256": res.Sha256,
		})
		return nil
	}
	fmt.Fprintf(cmd.OutOrStdout(), "uploaded %d bytes to %s (sha256=%s)\n", res.Size, remotePath, res.Sha256)
	return nil
}
