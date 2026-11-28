package main

import (
	"context"
	"fmt"
	"sort"

	"github.com/spf13/cobra"

	"github.com/pw0rld/agbridge/internal/cliclient"
)

// newGrepCmd searches file contents on the daemon via Client.Search.
// Default behaviour treats <pattern> as an RE2 regular expression; pass
// --literal (-F) for fixed-string literal matching. Path defaults to "."
// when omitted so invocations match conventional grep usage.
func newGrepCmd() *cobra.Command {
	var glob string
	var ignoreCase bool
	var literal bool
	var maxResults int
	cmd := &cobra.Command{
		Use:   "grep <pattern> [<path>]",
		Short: "Search file contents on the daemon",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts, err := loadOpts()
			if err != nil {
				return err
			}
			pattern := args[0]
			path := "."
			if len(args) == 2 {
				path = args[1]
			}
			return runGrep(cmd, pattern, path, glob, ignoreCase, maxResults, opts)
		},
	}
	cmd.Flags().StringVar(&glob, "glob", "", "optional **/*.go style file filter")
	cmd.Flags().BoolVar(&ignoreCase, "ignore-case", false, "case-insensitive match")
	cmd.Flags().BoolVarP(&literal, "literal", "F", false, "treat pattern as a literal string instead of a regular expression")
	cmd.Flags().IntVar(&maxResults, "max-results", 0, "cap total matches returned (0 = daemon default)")
	return cmd
}

// runGrep is the testable inner body. Tests inject opts.TLSConfig via
// (*phase4Env).newCLIOpts().
func runGrep(cmd *cobra.Command, pattern, path, glob string, ignoreCase bool, maxResults int, opts cliclient.Options) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), g.timeout)
	defer cancel()

	literal, _ := cmd.Flags().GetBool("literal")

	resolved, err := resolveArg(ctx, opts, path)
	if err != nil {
		return err
	}
	path = resolved

	res, err := cliclient.Invoke(ctx, opts, func(ctx context.Context, c *cliclient.Client) (cliclient.SearchResult, error) {
		return c.Search(ctx, cliclient.SearchRequest{
			Pattern:         pattern,
			Path:            path,
			Regex:           !literal,
			Glob:            glob,
			CaseInsensitive: ignoreCase,
			MaxResults:      maxResults,
		})
	})
	if err != nil {
		return callError(err, true)
	}

	matches := res.Results
	if g.json {
		printJSON(cmd.OutOrStdout(), map[string]any{
			"pattern":              pattern,
			"path":                 path,
			"results":              matches,
			"truncated":            res.Truncated,
			"total_matched":        res.TotalMatched,
			"total_files_searched": res.TotalFilesSearched,
			"duration_ms":          res.DurationMs,
		})
		return nil
	}

	// Stable file:line:col: snippet layout. Sort by (file, line, column)
	// so two runs on the same fixture produce identical bytes.
	sort.SliceStable(matches, func(i, j int) bool {
		if matches[i].File != matches[j].File {
			return matches[i].File < matches[j].File
		}
		if matches[i].Line != matches[j].Line {
			return matches[i].Line < matches[j].Line
		}
		return matches[i].Column < matches[j].Column
	})
	for _, m := range matches {
		fmt.Fprintf(cmd.OutOrStdout(), "%s:%d:%d: %s\n", m.File, m.Line, m.Column, m.Snippet)
	}
	if len(matches) == 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "(no matches in %d files)\n", res.TotalFilesSearched)
	}
	if res.Truncated {
		fmt.Fprintf(cmd.OutOrStdout(), "--- showing %d of %d matches (truncated) ---\n", len(matches), res.TotalMatched)
	}
	return nil
}
