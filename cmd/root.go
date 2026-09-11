package cmd

import (
	"github.com/spf13/cobra"
)

var (
	cfgFile     string
	clientCfg   string
	showVersion = "dev"
)

var rootCmd = &cobra.Command{
	Use:   "muxy",
	Short: "muxy — encrypted remote AI-agent sessions over tmux",
	Long: `muxy manages remote AI CLI harnesses (pi, codex, claude, ...) over
an end-to-end encrypted TLS channel, backed by tmux sessions.

  muxy setup                       # on the host: set password, cert, harnesses
  muxy daemon                      # on the host: serve sessions
  muxy create desktop pi-1 --harness pi
  muxy connect desktop pi-1
  muxy list desktop
  muxy delete desktop pi-1`,
}

func Execute() error {
	return rootCmd.Execute()
}

func init() {
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "server config path (default /etc/muxy/config.yaml)")
	rootCmd.PersistentFlags().StringVar(&clientCfg, "client-config", "", "client config path (default ~/.config/muxy/config.yaml)")
	rootCmd.AddCommand(newSetupCmd())
	rootCmd.AddCommand(newDaemonCmd())
	rootCmd.AddCommand(newCreateCmd())
	rootCmd.AddCommand(newConnectCmd())
	rootCmd.AddCommand(newDeleteCmd())
	rootCmd.AddCommand(newListCmd())
	rootCmd.AddCommand(newAddHostCmd())
}
