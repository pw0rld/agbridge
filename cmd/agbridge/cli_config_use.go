package main

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/pw0rld/agbridge/internal/state"
)

// newConfigUseCmd sets BridgeState.DefaultTarget to <name>. Refuses
// names that are not present in KnownDaemons so a typo doesn't silently
// point the CLI at a daemon we never enrolled.
func newConfigUseCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "use <name>",
		Short: "Set the default daemon target",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := stateJSONPath(g.stateDir)
			err := state.UpdateBridge(path, func(st *state.BridgeState) error {
				if _, ok := st.KnownDaemons[args[0]]; !ok {
					return cliError("unknown_target", args[0], false)
				}
				st.DefaultTarget = args[0]
				return nil
			})
			if err != nil {
				var typed commandError
				if errors.As(err, &typed) {
					return err
				}
				return cliError("state_update_failed", err.Error(), false)
			}
			if g.json {
				printJSON(cmd.OutOrStdout(), map[string]any{"default_target": args[0]})
				return nil
			}
			fmt.Fprintf(cmd.OutOrStdout(), "default target: %s\n", args[0])
			return nil
		},
	}
}
