package main

import (
	"context"
	"encoding/base64"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/pw0rld/agbridge/internal/cliclient"
)

// newCatCmd reads a file on the daemon via Client.ReadFile and writes
// its bytes to stdout. Mirrors `cat`. JSON mode emits the structured
// {path, content, sha256, size} envelope for valid UTF-8 text or
// {path, binary, encoding, content_b64, sha256, size} for binary data.
func newCatCmd() *cobra.Command {
	var offset int64
	var limit int64
	cmd := &cobra.Command{
		Use:   "cat <path>",
		Short: "Read a file from the daemon to stdout",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts, err := loadOpts()
			if err != nil {
				return err
			}
			return runCat(cmd, args[0], offset, limit, opts)
		},
	}
	cmd.Flags().Int64Var(&offset, "offset", 0, "skip the first N bytes")
	cmd.Flags().Int64Var(&limit, "limit", 0, "stop after N bytes (0 = unlimited up to daemon cap)")
	return cmd
}

// runCat is the testable inner body. Tests inject opts.TLSConfig via
// env.newCLIOpts() to bypass the production CertPin path.
func runCat(cmd *cobra.Command, path string, offset, limit int64, opts cliclient.Options) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), g.timeout)
	defer cancel()

	resolved, err := resolveArg(ctx, opts, path)
	if err != nil {
		return err
	}
	path = resolved

	res, err := cliclient.Invoke(ctx, opts, func(ctx context.Context, c *cliclient.Client) (cliclient.ReadFileResult, error) {
		return c.ReadFile(ctx, cliclient.ReadFileRequest{
			Path:   path,
			Offset: offset,
			Limit:  limit,
		})
	})
	if err != nil {
		return callError(err, true)
	}

	if g.json {
		if utf8.Valid(res.Data) {
			printJSON(cmd.OutOrStdout(), map[string]any{
				"path":    path,
				"size":    res.Size,
				"sha256":  res.Sha256,
				"content": string(res.Data),
			})
		} else {
			printJSON(cmd.OutOrStdout(), map[string]any{
				"path":        path,
				"size":        res.Size,
				"sha256":      res.Sha256,
				"binary":      true,
				"encoding":    "base64",
				"content_b64": base64.StdEncoding.EncodeToString(res.Data),
			})
		}
		return nil
	}
	// Default: raw bytes. No trailing newline injected — `cat` semantics.
	if _, err := cmd.OutOrStdout().Write(res.Data); err != nil {
		return err
	}
	return nil
}
