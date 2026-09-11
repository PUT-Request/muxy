package cmd

import (
	"github.com/spf13/cobra"

	"muxy/internal/daemon"
)

func newDaemonCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "daemon",
		Short: "Run the muxy server (on the host)",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadServerOrFail()
			if err != nil {
				return err
			}
			return daemon.Run(cfg)
		},
	}
}
