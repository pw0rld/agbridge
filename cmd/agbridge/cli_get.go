package main

import (
	"context"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/pw0rld/agbridge/internal/cliclient"
)

// newGetCmd downloads a file from the daemon via Client.Download.
// Uses dest_path streaming: cliclient writes chunks straight to a
// temporary file alongside the destination and atomically renames it
// after size + SHA-256 verification.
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
	cmd.Flags().BoolVar(&progress, "progress", false, "show byte counter on stderr")
	return cmd
}

// runGet is the testable inner body.
func runGet(cmd *cobra.Command, remotePath, localPath string, opts cliclient.Options) error {
	if info, err := os.Stat(localPath); err == nil && info.IsDir() {
		return cliError("is_a_directory", fmt.Sprintf("local destination %q is a directory", localPath), false)
	}

	ctx, cancel := context.WithTimeout(cmd.Context(), g.timeout)
	defer cancel()

	progress, _ := cmd.Flags().GetBool("progress")
	if progress {
		ctx = cliclient.WithEmitter(ctx, newProgressEmitter(cmd.ErrOrStderr(), "download"))
	}

	resolved, err := resolveArg(ctx, opts, remotePath)
	if err != nil {
		return err
	}
	remotePath = resolved

	res, err := cliclient.Invoke(ctx, opts, func(ctx context.Context, c *cliclient.Client) (cliclient.TransferResult, error) {
		return c.Download(ctx, cliclient.DownloadRequest{
			SrcPath:  remotePath,
			DestPath: localPath,
		})
	})
	if err != nil {
		return callError(err, true)
	}

	if g.json {
		printJSON(cmd.OutOrStdout(), map[string]any{
			"remote": remotePath,
			"local":  localPath,
			"size":   res.Size,
			"sha256": res.Sha256,
		})
		return nil
	}
	fmt.Fprintf(cmd.OutOrStdout(), "downloaded %d bytes to %s (sha256=%s)\n", res.Size, localPath, res.Sha256)
	return nil
}
