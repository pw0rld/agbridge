package main

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/pw0rld/agbridge/internal/cliclient"
)

// newEditCmd performs a literal old→new substitution on a file on the
// daemon via Client.EditFile. Atomic: the daemon backs up the original
// before swapping in the rewritten file. By default --old must occur
// exactly once; pass --replace-all to swap every occurrence.
func newEditCmd() *cobra.Command {
	var oldStr string
	var newStr string
	var replaceAll bool
	cmd := &cobra.Command{
		Use:   "edit <path>",
		Short: "Replace old_string with new_string in a file on the daemon",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts, err := loadOpts()
			if err != nil {
				return err
			}
			if oldStr == "" {
				return cliError("bad_payload", "--old is required and must not be empty", false)
			}
			return runEdit(cmd, args[0], oldStr, newStr, replaceAll, opts)
		},
	}
	cmd.Flags().StringVar(&oldStr, "old", "", "literal string to replace (required, non-empty)")
	cmd.Flags().StringVar(&newStr, "new", "", "replacement string (empty = delete)")
	cmd.Flags().BoolVar(&replaceAll, "replace-all", false, "replace every occurrence (default requires exactly one match)")
	return cmd
}

// runEdit is the testable inner body.
func runEdit(cmd *cobra.Command, path, oldStr, newStr string, replaceAll bool, opts cliclient.Options) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), g.timeout)
	defer cancel()

	resolved, err := resolveArg(ctx, opts, path)
	if err != nil {
		return err
	}
	path = resolved

	res, err := cliclient.Invoke(ctx, opts, func(ctx context.Context, c *cliclient.Client) (cliclient.EditFileResult, error) {
		return c.EditFile(ctx, cliclient.EditFileRequest{
			Path:       path,
			OldString:  oldStr,
			NewString:  newStr,
			ReplaceAll: replaceAll,
		})
	})
	if err != nil {
		return callError(err, false)
	}

	if g.json {
		out := map[string]any{
			"path":   path,
			"size":   res.Size,
			"sha256": res.Sha256,
		}
		if res.BackupPath != "" {
			out["backup_path"] = res.BackupPath
		}
		printJSON(cmd.OutOrStdout(), out)
		return nil
	}
	fmt.Fprintf(cmd.OutOrStdout(), "edited %d bytes in %s (sha256=%s)\n", res.Size, path, res.Sha256)
	if res.BackupPath != "" {
		fmt.Fprintf(cmd.OutOrStdout(), "backup: %s\n", res.BackupPath)
	}
	return nil
}
