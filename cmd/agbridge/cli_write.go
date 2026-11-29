package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/pw0rld/agbridge/internal/cliclient"
)

// newWriteCmd writes a file on the daemon via Client.WriteFile.
//
// Content sources, in priority order:
//   - --content "<string>"        inline literal
//   - --from-file <local-path>    read from local disk
//   - (default)                   read from stdin
func newWriteCmd() *cobra.Command {
	var content string
	var fromFile string
	var modeStr string
	var explicit bool
	cmd := &cobra.Command{
		Use:   "write <path>",
		Short: "Write a file on the daemon",
		Args:  cobra.ExactArgs(1),
		PreRun: func(cmd *cobra.Command, args []string) {
			// Track whether --content was given (even as empty string)
			// vs not given at all. Empty string is a valid zero-byte write.
			explicit = cmd.Flags().Changed("content")
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			opts, err := loadOpts()
			if err != nil {
				return err
			}
			mode, err := parseMode(modeStr)
			if err != nil {
				return cliError("bad_payload", err.Error(), false)
			}
			data, err := resolveWriteContent(cmd, content, explicit, fromFile)
			if err != nil {
				return cliError("bad_payload", err.Error(), false)
			}
			return runWrite(cmd, args[0], data, mode, opts)
		},
	}
	cmd.Flags().StringVar(&content, "content", "", "inline content (use empty string to touch a zero-byte file)")
	cmd.Flags().StringVar(&fromFile, "from-file", "", "read content from a local file path")
	cmd.Flags().StringVar(&modeStr, "mode", "", "file mode (octal, e.g. 0644); 0 preserves an existing file mode")
	return cmd
}

// resolveWriteContent picks the content source per the priority order
// documented on newWriteCmd. Returns the raw bytes.
func resolveWriteContent(cmd *cobra.Command, content string, explicit bool, fromFile string) ([]byte, error) {
	if explicit && fromFile != "" {
		return nil, fmt.Errorf("--content and --from-file are mutually exclusive")
	}
	if explicit {
		return []byte(content), nil
	}
	if fromFile != "" {
		return os.ReadFile(fromFile)
	}
	// Default: read stdin. cmd.InOrStdin() lets tests inject a buffer.
	return io.ReadAll(cmd.InOrStdin())
}

// runWrite is the testable inner body.
func runWrite(cmd *cobra.Command, path string, data []byte, mode uint32, opts cliclient.Options) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), g.timeout)
	defer cancel()

	resolved, err := resolveArg(ctx, opts, path)
	if err != nil {
		return err
	}
	path = resolved

	res, err := cliclient.Invoke(ctx, opts, func(ctx context.Context, c *cliclient.Client) (cliclient.WriteFileResult, error) {
		return c.WriteFile(ctx, cliclient.WriteFileRequest{
			Path: path,
			Data: data,
			Mode: mode,
		})
	})
	if err != nil {
		return callError(err, false)
	}

	if g.json {
		printJSON(cmd.OutOrStdout(), map[string]any{
			"path":          path,
			"bytes_written": res.Size,
			"sha256":        res.Sha256,
		})
		return nil
	}
	fmt.Fprintf(cmd.OutOrStdout(), "wrote %d bytes to %s (sha256=%s)\n", res.Size, path, res.Sha256)
	return nil
}
