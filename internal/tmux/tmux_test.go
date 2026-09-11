package tmux_test

import (
	"testing"

	"muxy/internal/tmux"
)

func TestValidateName(t *testing.T) {
	for _, ok := range []string{"pi-1", "a", "Codex_2", "x" + string(make([]byte, 0))} {
		_ = ok
	}
	good := []string{"pi-1", "a", "ABC_123-xyz"}
	for _, n := range good {
		if err := tmux.ValidateName(n); err != nil {
			t.Errorf("%q should be valid: %v", n, err)
		}
	}
	bad := []string{"", "-x", "; rm -rf /", "a b", "a/b", "$(x)", "x.y"}
	for _, n := range bad {
		if err := tmux.ValidateName(n); err == nil {
			t.Errorf("%q should be invalid", n)
		}
	}
}
