// Package tmux shells out to the tmux binary (argv only, no shell).
package tmux

import (
	"fmt"
	"os"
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

// New creates a detached session running the harness binary in workDir
// (server-side absolute path; empty means tmux default).
func (m Manager) New(session string, cols, rows int, workDir, binary string, args []string, env map[string]string) error {
	tmuxArgs := []string{"new-session", "-d", "-s", session, "-x", itoa(cols), "-y", itoa(rows)}
	if workDir != "" {
		tmuxArgs = append(tmuxArgs, "-c", workDir)
	}
	cmd := exec.Command(m.Bin, append(tmuxArgs, append([]string{binary}, args...)...)...)
	cmd.Env = environWith(env)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("tmux new-session: %v: %s", err, strings.TrimSpace(string(out)))
	}
	// Mouse wheel should scroll pane history, not send Up/Down keypresses
	// to the harness. history-limit gives a decent scrollback buffer.
	// Best-effort: a session without these is still usable.
	_, _ = m.run("set-option", "-t", session, "mouse", "on")
	_, _ = m.run("set-option", "-t", session, "history-limit", "50000")
	return nil
}

// Kill destroys the session, or reports "no such session".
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
	// Full login-ish environment: harness CLIs (node scripts, shims) often
	// need PATH/HOME/LANG etc. Start from the daemon's own env.
	env := os.Environ()
	seen := map[string]bool{}
	for _, kv := range env {
		if k, _, ok := strings.Cut(kv, "="); ok {
			seen[k] = true
		}
	}
	for k, v := range extra {
		if k == "PATH" {
			// PATH is additive: prepend extras so interpreters
			// (node, python, ...) resolve inside tmux sessions.
			for i, kv := range env {
				if kk, old, ok := strings.Cut(kv, "="); ok && kk == "PATH" {
					env[i] = "PATH=" + v + ":" + old
					seen[k] = true
				}
			}
			if !seen[k] {
				env = append(env, "PATH="+v)
			}
			continue
		}
		if seen[k] {
			for i, kv := range env {
				if kk, _, ok := strings.Cut(kv, "="); ok && kk == k {
					env[i] = k + "=" + v
				}
			}
		} else {
			env = append(env, k+"="+v)
		}
	}
	return env
}
