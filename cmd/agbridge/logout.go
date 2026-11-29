package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
)

// newLogoutCmd wipes local state and lock files. It does NOT contact the
// gateway to revoke credentials — that requires `agbridge gateway-revoke`
// run by the gateway operator.
func newLogoutCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Delete local state.json, lock file, and key files",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			stateDir := g.stateDir
			if stateDir == "" {
				stateDir = defaultStateDir()
			}
			removed := []string{}
			for _, name := range []string{"state.json", "state.json.lock", "bridge_noise.key", "daemon_noise.key"} {
				p := filepath.Join(stateDir, name)
				if err := os.Remove(p); err != nil {
					if os.IsNotExist(err) {
						continue
					}
					return cliError("state_unwritable", fmt.Sprintf("remove %s: %v", p, err), false)
				}
				removed = append(removed, name)
			}
			const note = "server-side credential is still valid until the gateway operator runs `agbridge gateway-revoke`."
			if g.json {
				printJSON(cmd.OutOrStdout(), map[string]any{
					"state_dir": stateDir,
					"removed":   removed,
					"note":      note,
				})
				return nil
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Local state in %s removed.\n", stateDir)
			fmt.Fprintln(cmd.ErrOrStderr(), "Note: "+note)
			return nil
		},
	}
}
