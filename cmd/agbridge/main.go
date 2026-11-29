package main

import (
	"os"

	"github.com/spf13/cobra"
)

const (
	groupRemote     = "remote"
	groupOnboarding = "onboarding"
	groupServer     = "server"
)

func main() {
	root := newRootCmd()
	if err := executeRoot(root); err != nil {
		os.Exit(1)
	}
}

func executeRoot(root *cobra.Command) error {
	if err := root.Execute(); err != nil {
		if !isAlreadyReported(err) {
			reportCLIError(root.ErrOrStderr(), err)
		}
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

func addGroupedCommands(root *cobra.Command, groupID string, cmds ...*cobra.Command) {
	for _, c := range cmds {
		c.GroupID = groupID
		root.AddCommand(c)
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

	root.AddGroup(
		&cobra.Group{ID: groupRemote, Title: "Remote Operations:"},
		&cobra.Group{ID: groupOnboarding, Title: "Onboarding & Config:"},
		&cobra.Group{ID: groupServer, Title: "Gateway & Daemon:"},
	)

	addGroupedCommands(root, groupRemote,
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
		newAIHelpCmd(),
	)
	addGroupedCommands(root, groupOnboarding,
		newEnrollCmd(),
		newDoctorCmd(),
		newTargetsCmd(),
		newConfigCmd(),
		newLogoutCmd(),
	)
	addGroupedCommands(root, groupServer,
		newGatewayCmd(),
		newDaemonCmd(),
		newIssueTokenCmd(),
		newGatewayListDevicesCmd(),
		newGatewayRevokeCmd(),
		newCertCmd(),
		newKeygenCmd(),
	)

	wrapArgumentErrors(root)
	return root
}
