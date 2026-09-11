package cmd

import (
	"fmt"
	"os"
	"os/exec"

	"muxy/internal/config"
)

func lookPath(bin string) (string, error) {
	p, err := exec.LookPath(bin)
	if err != nil {
		return "", fmt.Errorf("not found on PATH: %s", bin)
	}
	return p, nil
}

func loadServerOrFail() (*config.ServerConfig, error) {
	path := serverPath()
	cfg, err := config.LoadServerConfig(path)
	if err != nil {
		return nil, fmt.Errorf("%v (run `muxy setup` first%s)", err, sudoHint(path))
	}
	if st, err := os.Stat(path); err == nil {
		if st.Mode().Perm()&0o077 != 0 {
			fmt.Fprintf(os.Stderr, "warning: %s is group/world-readable; run: chmod 600 %s\n", path, path)
		}
	}
	return cfg, nil
}

func sudoHint(path string) string {
	if path == config.DefaultServerPath {
		return ", possibly with sudo"
	}
	return ""
}
