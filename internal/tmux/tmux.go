// Package tmux shells out to the tmux binary (argv only, no shell).
package tmux

import (
	"fmt"
	"os/exec"
	"regexp"
	"strings"
)

var validName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

func ValidateName(name string) error {
	if !validName.MatchString(name) {
		return fmt.Errorf("invalid session name %q: use 1-64 chars of [A-Za-z0-9_-], starting alphanumeric", name)
	}
	return nil
}

type Manager struct {
	Bin string
}

func (m Manager) run(args ...string) (string, error) {
	cmd := exec.Command(m.Bin, args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// Exists reports whether the session exists.
func (m Manager) Exists(session string) bool {
	cmd := exec.Command(m.Bin, "has-session", "-t", session)
	return cmd.Run() == nil
}

// New creates a detached session running the harness binary.
func (m Manager) New(session string, cols, rows int, binary string, args []string, env map[string]string) error {
	tmuxArgs := []string{"new-session", "-d", "-s", session, "-x", itoa(cols), "-y", itoa(rows)}
	cmd := exec.Command(m.Bin, append(tmuxArgs, append([]string{binary}, args...)...)...)
	cmd.Env = environWith(env)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("tmux new-session: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Kill destroys the session. Missing session is not an error when
// ignoreMissing is set.
func (m Manager) Kill(session string) error {
	out, err := m.run("kill-session", "-t", session)
	if err != nil && strings.Contains(out, "can't find session") {
		return fmt.Errorf("no such session %q", session)
	}
	return err
}

// AttachArgs returns argv for `tmux attach-session` (run under a pty).
func AttachArgs(session string) []string {
	return []string{"attach-session", "-t", session}
}

type SessionStatus struct {
	Name     string
	Attached bool
}

// List returns all sessions with attached state.
func (m Manager) List() ([]SessionStatus, error) {
	out, err := m.run("list-sessions", "-F", "#{session_name}:#{session_attached}")
	if err != nil {
		if strings.Contains(out, "no server running") {
			return nil, nil
		}
		return nil, fmt.Errorf("tmux list-sessions: %v: %s", err, out)
	}
	var res []SessionStatus
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		res = append(res, SessionStatus{Name: parts[0], Attached: parts[1] != "0"})
	}
	return res, nil
}

func itoa(n int) string {
	if n <= 0 {
		return "80"
	}
	return fmt.Sprintf("%d", n)
}

func environWith(extra map[string]string) []string {
	// Start from a minimal sane env; tmux needs TERM at least.
	env := []string{}
	for _, kv := range []string{"PATH", "HOME", "TERM", "LANG", "LC_ALL", "SHELL"} {
		for _, e := range splitEnviron() {
			if strings.HasPrefix(e, kv+"=") {
				env = append(env, e)
			}
		}
	}
	for k, v := range extra {
		env = append(env, k+"="+v)
	}
	return env
}
