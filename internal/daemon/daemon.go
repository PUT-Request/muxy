// Package daemon is the muxy TLS server: auth + tmux session management.
package daemon

import (
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/creack/pty"

	"muxy/internal/auth"
	"muxy/internal/config"
	"muxy/internal/proto"
	"muxy/internal/tmux"
)

type Server struct {
	cfg     *config.ServerConfig
	mgr     tmux.Manager
	tracker *auth.Tracker
	meta    *metaStore
}

type metaStore struct {
	mu sync.Mutex
	// session -> harness name, for list output
	harness map[string]string
	created map[string]time.Time
}

func Run(cfg *config.ServerConfig) error {
	fi, err := os.Stat(cfg.CertFile)
	if err != nil || fi.Size() == 0 {
		return fmt.Errorf("missing TLS certificate %s (run `muxy setup` first)", cfg.CertFile)
	}
	if cfg.PasswordHash == "" {
		return fmt.Errorf("no password_hash in config (run `muxy setup` first)")
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return fmt.Errorf("load TLS cert: %w", err)
	}
	s := &Server{
		cfg:     cfg,
		mgr:     tmux.Manager{Bin: cfg.TmuxBin},
		tracker: auth.NewTracker(cfg.Auth.MaxAttempts, cfg.Auth.LockoutSeconds),
		meta:    &metaStore{harness: map[string]string{}, created: map[string]time.Time{}},
	}
	ln, err := tls.Listen("tcp", cfg.Listen, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.Listen, err)
	}
	log.Printf("muxy daemon listening on %s", cfg.Listen)
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			continue
		}
		go s.handle(conn)
	}
}

func clientIP(conn net.Conn) string {
	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return conn.RemoteAddr().String()
	}
	return host
}

func (s *Server) handle(conn net.Conn) {
	defer conn.Close()
	ip := clientIP(conn)

	if d, locked := s.tracker.Locked(ip); locked {
		_ = proto.WriteJSON(conn, proto.FHelloResp, proto.HelloResp{OK: false, Error: fmt.Sprintf("too many failed attempts; try again in %s", d.Round(time.Second))})
		return
	}

	var hello proto.Hello
	if err := proto.ReadJSON(conn, proto.FHello, &hello); err != nil {
		return
	}
	pw := hello.Password
	// Clear the secret from the decoded struct right after copying.
	hello.Password = ""
	if !auth.VerifyPassword(s.cfg.PasswordHash, pw) {
		s.tracker.Fail(ip)
		_ = proto.WriteJSON(conn, proto.FHelloResp, proto.HelloResp{OK: false, Error: "invalid password"})
		return
	}
	s.tracker.Success(ip)

	switch hello.Action {
	case "list":
		sessions := s.listSessions()
		_ = proto.WriteJSON(conn, proto.FHelloResp, proto.HelloResp{OK: true, Sessions: sessions})
	case "delete":
		if err := tmux.ValidateName(hello.Session); err != nil {
			_ = proto.WriteJSON(conn, proto.FHelloResp, proto.HelloResp{OK: false, Error: err.Error()})
			return
		}
		if !s.mgr.Exists(hello.Session) {
			_ = proto.WriteJSON(conn, proto.FHelloResp, proto.HelloResp{OK: false, Error: fmt.Sprintf("no such session %q", hello.Session)})
			return
		}
		if err := s.mgr.Kill(hello.Session); err != nil {
			_ = proto.WriteJSON(conn, proto.FHelloResp, proto.HelloResp{OK: false, Error: err.Error()})
			return
		}
		s.meta.forget(hello.Session)
		_ = proto.WriteJSON(conn, proto.FHelloResp, proto.HelloResp{OK: true})
	case "create", "connect":
		s.handleAttach(conn, hello)
	default:
		_ = proto.WriteJSON(conn, proto.FHelloResp, proto.HelloResp{OK: false, Error: "unknown action"})
	}
}

func (s *Server) handleAttach(conn net.Conn, hello proto.Hello) {
	if err := tmux.ValidateName(hello.Session); err != nil {
		_ = proto.WriteJSON(conn, proto.FHelloResp, proto.HelloResp{OK: false, Error: err.Error()})
		return
	}
	if hello.Action == "create" {
		if s.mgr.Exists(hello.Session) {
			_ = proto.WriteJSON(conn, proto.FHelloResp, proto.HelloResp{OK: false, Error: fmt.Sprintf("session %q already exists (muxy connect %s or delete it first)", hello.Session, hello.Session)})
			return
		}
		h, ok := s.cfg.Harnesses[hello.Harness]
		if !ok {
			names := make([]string, 0, len(s.cfg.Harnesses))
			for k := range s.cfg.Harnesses {
				names = append(names, k)
			}
			sort.Strings(names)
			_ = proto.WriteJSON(conn, proto.FHelloResp, proto.HelloResp{OK: false, Error: fmt.Sprintf("unknown harness %q (known: %s)", hello.Harness, strings.Join(names, ", "))})
			return
		}
		if h.Binary == "" {
			_ = proto.WriteJSON(conn, proto.FHelloResp, proto.HelloResp{OK: false, Error: fmt.Sprintf("harness %q has no binary configured", hello.Harness)})
			return
		}
		cols, rows := hello.Cols, hello.Rows
		if cols <= 0 {
			cols = 80
		}
		if rows <= 0 {
			rows = 24
		}
		if hello.WorkDir != "" {
			if !filepath.IsAbs(hello.WorkDir) {
				_ = proto.WriteJSON(conn, proto.FHelloResp, proto.HelloResp{OK: false, Error: fmt.Sprintf("workdir %q must be an absolute server-side path", hello.WorkDir)})
				return
			}
			fi, err := os.Stat(hello.WorkDir)
			if err != nil || !fi.IsDir() {
				_ = proto.WriteJSON(conn, proto.FHelloResp, proto.HelloResp{OK: false, Error: fmt.Sprintf("workdir %q: no such directory on host", hello.WorkDir)})
				return
			}
		}
		args := append(append([]string{}, h.Args...), hello.HarnessArgs...)
		if err := s.mgr.New(hello.Session, cols, rows, hello.WorkDir, h.Binary, args, h.Env); err != nil {
			log.Printf("create session %q: %v", hello.Session, err)
			_ = proto.WriteJSON(conn, proto.FHelloResp, proto.HelloResp{OK: false, Error: err.Error()})
			return
		}
		s.meta.remember(hello.Session, hello.Harness)
	} else {
		if !s.mgr.Exists(hello.Session) {
			_ = proto.WriteJSON(conn, proto.FHelloResp, proto.HelloResp{OK: false, Error: fmt.Sprintf("no such session %q (muxy list to see sessions)", hello.Session)})
			return
		}
	}
	if err := proto.WriteJSON(conn, proto.FHelloResp, proto.HelloResp{OK: true}); err != nil {
		return
	}
	s.bridge(conn, hello.Session, hello.Cols, hello.Rows)
}

// bridge spawns `tmux attach-session` under a server-side pty and pumps
// bytes between the pty and the TLS connection.
func (s *Server) bridge(conn net.Conn, session string, cols, rows int) {
	cmd := exec.Command(s.mgr.Bin, tmux.AttachArgs(session)...)
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")
	ptmx, err := pty.Start(cmd)
	if err != nil {
		_ = proto.WriteFrame(conn, proto.FExit, []byte("failed to attach: "+err.Error()))
		return
	}
	defer func() {
		_ = ptmx.Close()
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()
	if cols > 0 && rows > 0 {
		_ = pty.Setsize(ptmx, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
	}

	done := make(chan struct{}, 2)

	// pty -> conn
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 8*1024)
		for {
			n, err := ptmx.Read(buf)
			if n > 0 {
				if werr := proto.WriteFrame(conn, proto.FData, buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				// tmux attach exited (session killed, etc.)
				_ = proto.WriteFrame(conn, proto.FExit, []byte("session ended"))
				return
			}
		}
	}()

	// conn -> pty
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			t, payload, err := proto.ReadFrame(conn)
			if err != nil {
				return
			}
			switch t {
			case proto.FData:
				if len(payload) > 0 {
					if _, err := ptmx.Write(payload); err != nil {
						return
					}
				}
			case proto.FResize:
				c, r, err := proto.DecodeResize(payload)
				if err == nil && c > 0 && r > 0 {
					_ = pty.Setsize(ptmx, &pty.Winsize{Cols: uint16(c), Rows: uint16(r)})
				}
			case proto.FDetach:
				// Client detached voluntarily: kill the attach child but
				// leave the tmux session running.
				_ = ptmx.Close()
				return
			default:
				// Ignore unknown/control frames (chunked JSON continuation
				// can't occur here, but be liberal).
			}
		}
	}()

	<-done
}

func (s *Server) listSessions() []proto.SessionInfo {
	statuses, err := s.mgr.List()
	if err != nil {
		return nil
	}
	s.meta.mu.Lock()
	defer s.meta.mu.Unlock()
	out := make([]proto.SessionInfo, 0, len(statuses))
	for _, st := range statuses {
		info := proto.SessionInfo{Name: st.Name, Attached: st.Attached, Harness: s.meta.harness[st.Name]}
		if t, ok := s.meta.created[st.Name]; ok {
			info.Created = t.Format(time.RFC3339)
		}
		out = append(out, info)
	}
	return out
}

func (m *metaStore) remember(session, harness string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.harness[session] = harness
	m.created[session] = time.Now()
}

func (m *metaStore) forget(session string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.harness, session)
	delete(m.created, session)
}
