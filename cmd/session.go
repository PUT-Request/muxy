package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"muxy/internal/client"
	"muxy/internal/config"
	"muxy/internal/proto"
	"muxy/internal/tmux"
)

func clientPath() (string, error) {
	if clientCfg != "" {
		return clientCfg, nil
	}
	return config.DefaultClientPath()
}

func loadClient() (*config.ClientConfig, error) {
	path, err := clientPath()
	if err != nil {
		return nil, err
	}
	return config.LoadClientConfig(path)
}

func newCreateCmd() *cobra.Command {
	var harness string
	var noAttach bool
	cmd := &cobra.Command{
		Use:   "create <host> <session> [workdir] [--harness NAME] [-- <harness-args...>]",
		Short: "Create a harness session on a host and attach",
		Long: `Create a tmux session running a harness, optionally in a server-side
working directory, and attach.

  muxy create desktop pi-1 --harness pi
  muxy create desktop pi-1 /root/projects/bot`,
		Args: cobra.RangeArgs(2, 3),
		RunE: func(cmd *cobra.Command, args []string) error {
			host, session := args[0], args[1]
			var workdir string
			if len(args) > 2 {
				workdir = args[2]
			}
			extra := extraArgs()
			return runCreate(host, session, workdir, harness, extra, noAttach)
		},
	}
	cmd.Flags().StringVar(&harness, "harness", "", "harness name from server config (default: prefix before first '-' in session)")
	cmd.Flags().BoolVar(&noAttach, "no-attach", false, "create detached, do not attach")
	return cmd
}

// extraArgs returns argv after `--` (harness passthrough).
func extraArgs() []string {
	// Cobra strips `--`; recover from os.Args.
	raw := os.Args
	for i, a := range raw {
		if a == "--" && i+1 < len(raw) {
			return raw[i+1:]
		}
	}
	return nil
}

func runCreate(host, session, workdir, harness string, extra []string, noAttach bool) error {
	if err := tmux.ValidateName(session); err != nil {
		return err
	}
	cfg, err := loadClient()
	if err != nil {
		return err
	}
	if harness == "" {
		// Prefix heuristic: pi-1 -> pi.
		if idx := strings.Index(session, "-"); idx > 0 {
			harness = session[:idx]
		} else {
			return fmt.Errorf("cannot infer harness from %q; pass --harness NAME (see server harnesses: in /etc/muxy/config.yaml)", session)
		}
	}
	target, isWS := client.ResolveHost(cfg, host)
	pw, err := client.PromptPassword(fmt.Sprintf("Password for %s: ", target))
	if err != nil {
		return err
	}
	cols, rows, termEnv := client.TermSize()
	hello := proto.Hello{
		Action: "create", Session: session, Harness: harness, WorkDir: workdir,
		HarnessArgs: extra, Cols: cols, Rows: rows, Term: termEnv,
	}
	conn, _, err := client.DialHost(target, isWS, pw, hello)
	pw = ""
	if err != nil {
		return err
	}
	defer conn.Close()
	if noAttach {
		fmt.Printf("Created %s on %s (harness %s, detached).\n", session, host, harness)
		return nil
	}
	fmt.Printf("Created %s on %s (harness %s). Ctrl-] to detach.\n", session, host, harness)
	return client.Attach(conn)
}

func newConnectCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "connect <host> <session>",
		Short: "Attach to an existing session",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			host, session := args[0], args[1]
			if err := tmux.ValidateName(session); err != nil {
				return err
			}
			cfg, err := loadClient()
			if err != nil {
				return err
			}
			target, isWS := client.ResolveHost(cfg, host)
			pw, err := client.PromptPassword(fmt.Sprintf("Password for %s: ", target))
			if err != nil {
				return err
			}
			cols, rows, termEnv := client.TermSize()
			conn, _, err := client.DialHost(target, isWS, pw, proto.Hello{
				Action: "connect", Session: session, Cols: cols, Rows: rows, Term: termEnv,
			})
			pw = ""
			if err != nil {
				return err
			}
			defer conn.Close()
			fmt.Printf("Attached to %s on %s. Ctrl-] to detach.\n", session, host)
			return client.Attach(conn)
		},
	}
}

func newDeleteCmd() *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "delete <host> <session>",
		Short: "Kill a session on a host",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			host, session := args[0], args[1]
			if err := tmux.ValidateName(session); err != nil {
				return err
			}
			if !force {
				fmt.Printf("Delete session %q on %s? [y/N] ", session, host)
				var ans string
				if _, err := fmt.Scanln(&ans); err != nil {
					return fmt.Errorf("aborted")
				}
				ans = strings.TrimSpace(strings.ToLower(ans))
				if ans != "y" && ans != "yes" {
					return fmt.Errorf("aborted")
				}
			}
			cfg, err := loadClient()
			if err != nil {
				return err
			}
			target, isWS := client.ResolveHost(cfg, host)
			pw, err := client.PromptPassword(fmt.Sprintf("Password for %s: ", target))
			if err != nil {
				return err
			}
			conn, _, err := client.DialHost(target, isWS, pw, proto.Hello{Action: "delete", Session: session})
			pw = ""
			if err != nil {
				return err
			}
			conn.Close()
			fmt.Printf("Deleted %s on %s.\n", session, host)
			return nil
		},
	}
	cmd.Flags().BoolVarP(&force, "force", "f", false, "skip confirmation")
	return cmd
}

func newListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list <host>",
		Short: "List sessions on a host",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			host := args[0]
			cfg, err := loadClient()
			if err != nil {
				return err
			}
			target, isWS := client.ResolveHost(cfg, host)
			pw, err := client.PromptPassword(fmt.Sprintf("Password for %s: ", target))
			if err != nil {
				return err
			}
			conn, resp, err := client.DialHost(target, isWS, pw, proto.Hello{Action: "list"})
			pw = ""
			if err != nil {
				return err
			}
			conn.Close()
			if len(resp.Sessions) == 0 {
				fmt.Println("(no sessions)")
				return nil
			}
			fmt.Printf("%-20s %-10s %-9s %s\n", "SESSION", "HARNESS", "ATTACHED", "CREATED")
			for _, s := range resp.Sessions {
				att := "no"
				if s.Attached {
					att = "yes"
				}
				fmt.Printf("%-20s %-10s %-9s %s\n", s.Name, s.Harness, att, s.Created)
			}
			return nil
		},
	}
}

func newAddHostCmd() *cobra.Command {
	var wsURL string
	cmd := &cobra.Command{
		Use:   "add-host <alias> <addr> [--url wss://host/muxy]",
		Short: "Pin a host alias (e.g. muxy add-host desktop 192.168.1.50)",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			alias := args[0]
			path, err := clientPath()
			if err != nil {
				return err
			}
			cfg, err := config.LoadClientConfig(path)
			if err != nil {
				cfg = &config.ClientConfig{Hosts: map[string]config.HostEntry{}, Defaults: config.DefaultsEntry{Port: config.DefaultPort}}
			}
			if cfg.Hosts == nil {
				cfg.Hosts = map[string]config.HostEntry{}
			}
			entry := cfg.Hosts[alias]
			if wsURL != "" {
				if !strings.HasPrefix(wsURL, "ws://") && !strings.HasPrefix(wsURL, "wss://") {
					return fmt.Errorf("--url must start with ws:// or wss://")
				}
				entry.URL = wsURL
				entry.Addr = ""
			} else {
				if len(args) < 2 {
					return fmt.Errorf("usage: muxy add-host <alias> <addr> [--url wss://host/muxy]")
				}
				target, isWS := client.ResolveHost(cfg, args[1])
				if isWS {
					entry.URL = target
					entry.Addr = ""
				} else {
					entry.Addr = target
					entry.URL = ""
				}
			}
			cfg.Hosts[alias] = entry
			if err := config.SaveClientConfig(path, cfg); err != nil {
				return err
			}
			if entry.URL != "" {
				fmt.Printf("Saved host %q -> %s in %s\n", alias, entry.URL, path)
			} else {
				fmt.Printf("Saved host %q -> %s in %s\n", alias, entry.Addr, path)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&wsURL, "url", "", "websocket URL for proxied hosts (ws:// or wss://)")
	return cmd
}
