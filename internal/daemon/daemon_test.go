package daemon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"muxy/internal/auth"
	"muxy/internal/config"
	"muxy/internal/frameconn"
	"muxy/internal/proto"
	"muxy/internal/tlscert"
	"muxy/internal/tmux"
)

func testServer(t *testing.T, harnessBin string, harnessArgs []string) (addr string, cleanup func()) {
	t.Helper()
	dir := t.TempDir()
	hash, err := auth.HashPassword("testpassword123")
	if err != nil {
		t.Fatal(err)
	}
	certFile := dir + "/cert.pem"
	keyFile := dir + "/key.pem"
	if err := tlscert.Generate(certFile, keyFile); err != nil {
		t.Fatal(err)
	}
	cfg := &config.ServerConfig{
		Listen:       "127.0.0.1:0",
		PasswordHash: hash,
		CertFile:     certFile,
		KeyFile:      keyFile,
		TmuxBin:      "tmux",
		Harnesses: map[string]config.Harness{
			"pi": {Binary: harnessBin, Args: harnessArgs},
		},
		Auth: config.AuthConfig{MaxAttempts: 5, LockoutSeconds: 30},
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", cfg.Listen, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: cfg, mgr: tmux.Manager{Bin: "tmux"}, tracker: auth.NewTracker(5, 30), meta: &metaStore{harness: map[string]string{}, created: map[string]time.Time{}}}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handleConn(&frameconn.TCPConn{C: conn}, clientIP(conn))
		}
	}()
	return ln.Addr().String(), func() {
		ln.Close()
		for _, sess := range []string{"e2e-pi-1", "e2e-pi-2"} {
			_ = s.mgr.Kill(sess)
		}
	}
}

func dialHello(t *testing.T, addr, password string, h proto.Hello) (net.Conn, proto.HelloResp) {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return fmt.Errorf("no cert")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h.Password = password
	if err := proto.WriteJSON(conn, proto.FHello, h); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	var resp proto.HelloResp
	if err := proto.ReadJSON(conn, proto.FHelloResp, &resp); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	return conn, resp
}

func TestE2EListCreateDelete(t *testing.T) {
	if _, err := os.Stat("/opt/homebrew/bin/tmux"); err != nil {
		if _, err2 := os.Stat("/usr/bin/tmux"); err2 != nil {
			t.Skip("tmux not installed")
		}
	}
	addr, cleanup := testServer(t, "/bin/sleep", []string{"30"})
	defer cleanup()
	mgr := tmux.Manager{Bin: "tmux"}

	// Wrong password.
	conn, resp := dialHello(t, addr, "wrong", proto.Hello{Action: "list"})
	conn.Close()
	if resp.OK {
		t.Fatal("wrong password should fail")
	}

	// List empty.
	conn, resp = dialHello(t, addr, "testpassword123", proto.Hello{Action: "list"})
	conn.Close()
	if !resp.OK || len(resp.Sessions) != 0 {
		t.Fatalf("list: %+v", resp)
	}

	// Create.
	conn, resp = dialHello(t, addr, "testpassword123", proto.Hello{Action: "create", Session: "e2e-pi-1", Harness: "pi", Cols: 80, Rows: 24})
	if !resp.OK {
		conn.Close()
		t.Fatalf("create: %+v", resp)
	}
	// Drain: server bridges `tmux attach`; sleep keeps session alive. Read one
	// data frame then detach.
	_, _, _ = proto.ReadFrame(conn)
	_ = proto.WriteFrame(conn, proto.FDetach, nil)
	conn.Close()
	time.Sleep(300 * time.Millisecond)
	if !mgr.Exists("e2e-pi-1") {
		t.Fatal("tmux session e2e-pi-1 should survive detach")
	}

	// Duplicate create fails.
	conn, resp = dialHello(t, addr, "testpassword123", proto.Hello{Action: "create", Session: "e2e-pi-1", Harness: "pi"})
	conn.Close()
	if resp.OK {
		t.Fatal("duplicate create should fail")
	}

	// Connect missing fails.
	conn, resp = dialHello(t, addr, "testpassword123", proto.Hello{Action: "connect", Session: "e2e-nope"})
	conn.Close()
	if resp.OK {
		t.Fatal("connect missing should fail")
	}

	// Bad name rejected.
	conn, resp = dialHello(t, addr, "testpassword123", proto.Hello{Action: "delete", Session: "bad;name"})
	conn.Close()
	if resp.OK {
		t.Fatal("bad name should fail")
	}

	// List shows session.
	conn, resp = dialHello(t, addr, "testpassword123", proto.Hello{Action: "list"})
	conn.Close()
	if !resp.OK || len(resp.Sessions) != 1 || resp.Sessions[0].Name != "e2e-pi-1" {
		t.Fatalf("list after create: %+v", resp)
	}

	// Delete.
	conn, resp = dialHello(t, addr, "testpassword123", proto.Hello{Action: "delete", Session: "e2e-pi-1"})
	conn.Close()
	if !resp.OK {
		t.Fatalf("delete: %+v", resp)
	}
	if mgr.Exists("e2e-pi-1") {
		t.Fatal("tmux session should be gone after delete")
	}

	// Delete missing fails.
	conn, resp = dialHello(t, addr, "testpassword123", proto.Hello{Action: "delete", Session: "e2e-pi-1"})
	conn.Close()
	if resp.OK {
		t.Fatal("second delete should fail")
	}
}

// TestE2EWebSocket runs the same lifecycle over the WS transport using an
// httptest server with the daemon's WS handler and cert.
func TestE2EWebSocket(t *testing.T) {
	if _, err := os.Stat("/opt/homebrew/bin/tmux"); err != nil {
		if _, err2 := os.Stat("/usr/bin/tmux"); err2 != nil {
			t.Skip("tmux not installed")
		}
	}
	dir := t.TempDir()
	hash, err := auth.HashPassword("testpassword123")
	if err != nil {
		t.Fatal(err)
	}
	certFile := dir + "/cert.pem"
	keyFile := dir + "/key.pem"
	if err := tlscert.Generate(certFile, keyFile); err != nil {
		t.Fatal(err)
	}
	cfg := &config.ServerConfig{
		PasswordHash: hash,
		CertFile:     certFile,
		KeyFile:      keyFile,
		WSPath:       "/muxy",
		TmuxBin:      "tmux",
		Harnesses:    map[string]config.Harness{"pi": {Binary: "/bin/sleep", Args: []string{"30"}}},
		Auth:         config.AuthConfig{MaxAttempts: 5, LockoutSeconds: 30},
	}
	s := &Server{cfg: cfg, mgr: tmux.Manager{Bin: "tmux"}, tracker: auth.NewTracker(5, 30), meta: &metaStore{harness: map[string]string{}, created: map[string]time.Time{}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wc, err := frameconn.AcceptWS(w, r)
		if err != nil {
			return
		}
		s.handleConn(wc, "127.0.0.1")
	}))
	defer srv.Close()
	defer func() { _ = s.mgr.Kill("e2e-ws-1") }()

	// Plain ws:// here: the unit under test is frame mapping + session
	// logic, not TLS (covered by TCP tests + client TOFU tests).
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/muxy"
	ctx := context.Background()

	hello := func(action, session string) (frameconn.Conn, proto.HelloResp) {
		t.Helper()
		fc, err := frameconn.DialWS(ctx, wsURL, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		h := proto.Hello{Password: "testpassword123", Action: action, Session: session, Harness: "pi", Cols: 80, Rows: 24}
		if err := fc.WriteJSON(ctx, proto.FHello, h); err != nil {
			fc.Close()
			t.Fatal(err)
		}
		var resp proto.HelloResp
		if err := fc.ReadJSON(ctx, proto.FHelloResp, &resp); err != nil {
			fc.Close()
			t.Fatal(err)
		}
		return fc, resp
	}

	// Create.
	fc, resp := hello("create", "e2e-ws-1")
	if !resp.OK {
		fc.Close()
		t.Fatalf("create: %+v", resp)
	}
	_, _, _ = fc.ReadFrame(ctx)
	_ = fc.WriteFrame(ctx, proto.FDetach, nil)
	fc.Close()
	time.Sleep(300 * time.Millisecond)
	if !s.mgr.Exists("e2e-ws-1") {
		t.Fatal("tmux session e2e-ws-1 should survive detach")
	}

	fc, resp = hello("list", "")
	fc.Close()
	if !resp.OK || len(resp.Sessions) != 1 || resp.Sessions[0].Name != "e2e-ws-1" {
		t.Fatalf("list: %+v", resp)
	}

	fc, resp = hello("delete", "e2e-ws-1")
	fc.Close()
	if !resp.OK {
		t.Fatalf("delete: %+v", resp)
	}
	if s.mgr.Exists("e2e-ws-1") {
		t.Fatal("session should be gone")
	}
}
