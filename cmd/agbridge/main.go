package main

import (
	"os"

	"github.com/spf13/cobra"
)

func main() {
	root := newRootCmd()
	if err := executeRoot(root); err != nil {
		os.Exit(1)
	}
}

func executeRoot(root *cobra.Command) error {
	if err := root.Execute(); err != nil {
		reportCLIError(root.ErrOrStderr(), err)
		return err
	}
	return nil
}

func wrapArgumentErrors(cmd *cobra.Command) {
	if args := cmd.Args; args != nil {
		cmd.Args = func(cmd *cobra.Command, values []string) error {
			if err := args(cmd, values); err != nil {
				return cliError("bad_payload", err.Error(), false)
			}
			return nil
		}
	}
	for _, child := range cmd.Commands() {
		wrapArgumentErrors(child)
	}
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "agbridge",
		Short:         "AI agent remote operation surface over restrictive networks",
		Version:       agbridgeVersion,
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return cliError("bad_payload", err.Error(), false)
	})
	root.SetVersionTemplate("{{.Version}}\n")
	registerGlobalFlags(root)
	root.AddCommand(
		newGatewayCmd(), newDaemonCmd(),
		newCertCmd(), newKeygenCmd(),
		newIssueTokenCmd(), newEnrollCmd(),
		newConfigCmd(), newLogoutCmd(), newDoctorCmd(),
		newGatewayListDevicesCmd(), newGatewayRevokeCmd(),
		// CLI subcommands (v0.0.2)
		newTargetsCmd(),
		newAIHelpCmd(),
		newStatusCmd(),
		newCapsCmd(),
		newLsCmd(),
		newCatCmd(),
		newStatCmd(),
		newGrepCmd(),
		newWriteCmd(),
		newEditCmd(),
		newExecCmd(),
		newPutCmd(),
		newGetCmd(),
		newCdCmd(),
		newPwdCmd(),
	)
	wrapArgumentErrors(root)
	return root
}
