package cmd

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"muxy/internal/auth"
	"muxy/internal/config"
	"muxy/internal/tlscert"
)

func serverPath() string {
	if cfgFile != "" {
		return cfgFile
	}
	return config.DefaultServerPath
}

func newSetupCmd() *cobra.Command {
	var (
		bindPort   int
		wsBindPort int
		tmuxBin    string
	)
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "Initialize this host: password, TLS cert, harness map",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSetup(bindPort, wsBindPort, tmuxBin)
		},
	}
	cmd.Flags().IntVar(&bindPort, "port", config.DefaultPort, "daemon TCP listen port")
	cmd.Flags().IntVar(&wsBindPort, "ws-port", config.DefaultWSPort, "daemon websocket listen port (0 to disable)")
	cmd.Flags().StringVar(&tmuxBin, "tmux", "tmux", "path to tmux binary")
	return cmd
}

func runSetup(port, wsPort int, tmuxBin string) error {
	path := serverPath()
	dir := filepath.Dir(path)

	var existing *config.ServerConfig
	if _, err := os.Stat(path); err == nil {
		existing, _ = config.LoadServerConfig(path)
		fmt.Printf("Found existing config at %s — values will be reused unless changed.\n", path)
	}

	pw1, err := readPassword("New muxy password: ")
	if err != nil {
		return err
	}
	pw2, err := readPassword("Confirm password: ")
	if err != nil {
		return err
	}
	if pw1 != pw2 {
		return fmt.Errorf("passwords do not match")
	}
	if len(pw1) < 8 {
		return fmt.Errorf("password must be at least 8 characters")
	}
	hash, err := auth.HashPassword(pw1)
	pw1, pw2 = "", ""
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}

	cfg := config.DefaultServerConfig(dir)
	if existing != nil {
		cfg = *existing
		cfg.PasswordHash = hash
	} else {
		cfg.PasswordHash = hash
		cfg.Listen = fmt.Sprintf(":%d", port)
		cfg.TmuxBin = tmuxBin
		cfg.Harnesses = map[string]config.Harness{
			"pi":     {Binary: "pi"},
			"codex":  {Binary: "codex"},
			"claude": {Binary: "claude"},
		}
	}
	if wsPort == 0 {
		cfg.WSListen = "" // disabled
	} else if wsPort != config.DefaultWSPort {
		cfg.WSListen = fmt.Sprintf(":%d", wsPort)
	}
	if port != config.DefaultPort {
		cfg.Listen = fmt.Sprintf(":%d", port)
	}
	if tmuxBin != "tmux" {
		cfg.TmuxBin = tmuxBin
	}

	// Resolve tmux.
	tmuxPath, err := resolveBin(cfg.TmuxBin)
	if err != nil {
		return fmt.Errorf("tmux not found (%q): install tmux and re-run setup", cfg.TmuxBin)
	}
	cfg.TmuxBin = tmuxPath

	// Validate harness binaries (warn only — user edits config.yaml manually).
	// Resolved absolute paths are written back so the daemon doesn't depend
	// on the invoking shell's PATH (e.g. nvm shims under systemd).
	fmt.Println("\nValidating harnesses (edit binary paths in config afterwards):")
	sorted := make([]string, 0, len(cfg.Harnesses))
	for name := range cfg.Harnesses {
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)
	for _, name := range sorted {
		h := cfg.Harnesses[name]
		if p, err := resolveBin(h.Binary); err != nil {
			fmt.Printf("  [miss] %-8s %s (not on PATH — set full path in %s)\n", name, h.Binary, path)
		} else {
			fmt.Printf("  [ok]   %-8s %s\n", name, p)
			if p != h.Binary {
				h.Binary = p
				cfg.Harnesses[name] = h
			}
		}
	}

	// TLS cert.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	if _, err := os.Stat(cfg.CertFile); os.IsNotExist(err) {
		fmt.Println("\nGenerating self-signed TLS certificate...")
		if err := tlscert.Generate(cfg.CertFile, cfg.KeyFile); err != nil {
			return fmt.Errorf("generate cert: %w", err)
		}
	} else {
		fmt.Println("\nReusing existing TLS certificate.")
	}

	if err := config.SaveServerConfig(path, &cfg); err != nil {
		return fmt.Errorf("write config: %w (hint: run with sudo for %s)", err, path)
	}
	fp, err := tlscert.Fingerprint(cfg.CertFile)
	if err != nil {
		return err
	}
	fmt.Printf("\nSetup complete.\n  config: %s\n  cert SHA256: %s\n\n", path, fp)
	fmt.Printf("Harness binaries live in %s under `harnesses:` — edit name->binary there.\n", path)
	fmt.Println("Start the server with:  muxy daemon")
	fmt.Println("From a client, pair with: muxy add-host <alias> <this-host>:7222")
	return nil
}

func resolveBin(bin string) (string, error) {
	if strings.Contains(bin, string(os.PathSeparator)) {
		fi, err := os.Stat(bin)
		if err != nil {
			return "", err
		}
		if fi.IsDir() || fi.Mode().Perm()&0o111 == 0 {
			return "", fmt.Errorf("not executable")
		}
		return bin, nil
	}
	return lookPath(bin)
}

var pipedReader = bufio.NewReader(os.Stdin)

func readPassword(prompt string) (string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, prompt)
		pw, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return string(pw), nil
	}
	// Piped input (tests / scripts): read one line without a prompt.
	// NOTE: shared reader — a fresh bufio.Reader per call would swallow
	// buffered lines meant for the next prompt.
	line, err := pipedReader.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("read password: stdin is not a terminal and no piped input: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}
