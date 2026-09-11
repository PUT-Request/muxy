package daemon

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"muxy/internal/auth"
	"muxy/internal/config"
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
			go s.handle(conn)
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
