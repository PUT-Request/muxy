package tmux

import "os"

func splitEnviron() []string { return os.Environ() }
