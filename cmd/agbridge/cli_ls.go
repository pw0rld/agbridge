package main

import (
	"context"
	"fmt"
	"io"
	"path"
	"sort"

	"github.com/spf13/cobra"

	"github.com/pw0rld/agbridge/internal/cliclient"
	"github.com/pw0rld/agbridge/internal/fsproto"
)

// lsWalk is one (path, entries) pair captured during an `agbridge ls`
// invocation. A single non-recursive call produces exactly one walk;
// --recursive emits one per visited directory in BFS order.
type lsWalk struct {
	Path    string             `json:"path"`
	Entries []fsproto.DirEntry `json:"entries"`
}

// newLsCmd lists a directory on the daemon via Client.ListDir.
// Non-recursive by default. --recursive expands children client-side via
// repeated round-trips; --depth caps that walk (0 = unlimited).
func newLsCmd() *cobra.Command {
	var recursive bool
	var depth int
	cmd := &cobra.Command{
		Use:   "ls [path]",
		Short: "List directory entries on the daemon",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts, err := loadOpts()
			if err != nil {
				return err
			}
			arg := ""
			if len(args) == 1 {
				arg = args[0]
			}
			return runLs(cmd, arg, recursive, depth, opts)
		},
	}
	cmd.Flags().BoolVarP(&recursive, "recursive", "R", false, "descend into subdirectories (client-side walk)")
	cmd.Flags().IntVar(&depth, "depth", 0, "max recursion depth when --recursive (0 = unlimited)")
	return cmd
}

// runLs is the testable inner body. Tests inject opts.TLSConfig via
// (*phase4Env).newCLIOpts() instead of going through loadOpts.
func runLs(cmd *cobra.Command, root string, recursive bool, depth int, opts cliclient.Options) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), g.timeout)
	defer cancel()

	resolved, err := resolveArg(ctx, opts, root)
	if err != nil {
		return err
	}
	root = resolved

	walks, err := cliclient.Invoke(ctx, opts, func(ctx context.Context, c *cliclient.Client) ([]lsWalk, error) {
		var collected []lsWalk
		queue := []string{root}
		seenDepth := map[string]int{root: 0}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			res, err := c.ListDir(ctx, cliclient.ListDirRequest{Path: cur})
			if err != nil {
				return nil, err
			}
			collected = append(collected, lsWalk{Path: cur, Entries: res.Entries})
			if !recursive {
				continue
			}
			curDepth := seenDepth[cur]
			if depth > 0 && curDepth >= depth {
				continue
			}
			for _, e := range res.Entries {
				if e.Type != "dir" {
					continue
				}
				sub := path.Join(cur, e.Name)
				if _, dup := seenDepth[sub]; dup {
					continue
				}
				seenDepth[sub] = curDepth + 1
				queue = append(queue, sub)
			}
		}
		return collected, nil
	})
	if err != nil {
		return callError(err, true)
	}

	if g.json {
		printJSON(cmd.OutOrStdout(), map[string]any{
			"root":      root,
			"recursive": recursive,
			"depth":     depth,
			"walks":     walks,
		})
		return nil
	}
	return renderWalks(cmd.OutOrStdout(), walks)
}

func renderWalks(w io.Writer, walks []lsWalk) error {
	for i, wk := range walks {
		if i > 0 {
			fmt.Fprintln(w)
		}
		if len(walks) > 1 {
			fmt.Fprintf(w, "%s:\n", wk.Path)
		}
		sort.SliceStable(wk.Entries, func(i, j int) bool { return wk.Entries[i].Name < wk.Entries[j].Name })
		for _, e := range wk.Entries {
			fmt.Fprintf(w, "%-4s %10d %o %s\n", e.Type, e.Size, e.Mode, e.Name)
		}
		if len(wk.Entries) == 0 {
			fmt.Fprintln(w, "(empty directory)")
		}
	}
	return nil
}
