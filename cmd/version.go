package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

var (
	Version   = "v1.0.0"
	GitCommit = "HEAD"
	BuildTime = "unknown"
)

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version number of gowallet",
		Long:  "Print the build version and git commit hash of gowallet.",
		RunE: func(cmd *cobra.Command, args []string) error {
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "Version: %s\nGit Commit: %s\nBuild Time: %s\n", Version, GitCommit, BuildTime)
			return err
		},
	}
}
