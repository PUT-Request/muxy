// Package client dials muxy daemons: TOFU + password + PTY attach.
package client

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"muxy/internal/config"
	"muxy/internal/frameconn"
	"muxy/internal/proto"
	"muxy/internal/tlscert"
)

var pipedStdin = bufio.NewReader(os.Stdin)

// ResolveHost returns how to reach a host: either a TCP addr or a WS URL.
// The boolean is true when the host uses a WebSocket URL.
func ResolveHost(cfg *config.ClientConfig, host string) (target string, isWS bool) {
	if cfg != nil {
		if h, ok := cfg.Hosts[host]; ok {
			if h.URL != "" {
				return h.URL, true
			}
			if h.Addr != "" {
				return withPort(h.Addr, cfg.Defaults.Port), false
			}
		}
	}
	// Raw values: URL stays as-is, bare addr gets the default port.
	if strings.HasPrefix(host, "ws://") || strings.HasPrefix(host, "wss://") {
		return host, true
	}
	return withPort(host, defaultPort(cfg)), false
}

func defaultPort(cfg *config.ClientConfig) int {
	if cfg != nil && cfg.Defaults.Port != 0 {
		return cfg.Defaults.Port
	}
	return config.DefaultPort
}

func withPort(addr string, port int) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return fmt.Sprintf("%s:%d", addr, port)
}

// Dial authenticated TLS with TOFU cert pinning. Returns the connection
// after the server accepted HELLO (for create/connect, ready for PTY
// streaming; for delete/list the server closes after the reply).
// Kept for compatibility; new code should use DialHost which also handles
// WebSocket URLs.
func Dial(addr, password string, hello proto.Hello) (net.Conn, *proto.HelloResp, error) {
	fc, resp, err := DialHost(addr, false, password, hello)
	if err != nil {
		return nil, nil, err
	}
	tcp, ok := fc.(*frameconn.TCPConn)
	if !ok {
		fc.Close()
		return nil, nil, fmt.Errorf("internal error: expected TCP conn")
	}
	return tcp.C, resp, nil
}

// DialHost dials either a TCP addr (isWS=false) or a ws(s):// URL and
// performs the HELLO handshake. Returns a transport-agnostic Conn.
func DialHost(target string, isWS bool, password string, hello proto.Hello) (frameconn.Conn, *proto.HelloResp, error) {
	if isWS {
		return dialWS(target, password, hello)
	}
	return dialTCP(target, password, hello)
}

func dialTCP(addr, password string, hello proto.Hello) (frameconn.Conn, *proto.HelloResp, error) {
	fc, fp, err := openTCP(addr)
	if err != nil {
		return nil, nil, err
	}
	if err := checkTOFU(addr, fp, "host"); err != nil {
		fc.Close()
		return nil, nil, err
	}
	return helloHandshake(fc, password, hello)
}

// openTCP dials TLS and returns the conn plus the peer cert fingerprint.
func openTCP(addr string) (frameconn.Conn, string, error) {
	var peerFP string
	conn, err := dialTLS(addr, &peerFP)
	if err != nil {
		return nil, "", err
	}
	return &frameconn.TCPConn{C: conn}, peerFP, nil
}

// checkTOFU pins or verifies a fingerprint in known_hosts, keyed by addr.
func checkTOFU(addr, peerFP, kind string) error {
	khPath, _ := config.KnownHostsPath()
	kh, err := config.LoadKnownHosts(khPath)
	if err != nil {
		return err
	}
	pinned, known := kh.Hosts[addr]
	if !known {
		answer, err := askTrust(addr, peerFP)
		if err != nil {
			return err
		}
		if answer != "y" && answer != "yes" {
			return fmt.Errorf("%s not trusted, aborted", kind)
		}
		kh.Hosts[addr] = config.KnownHostEntry{FingerprintSHA256: peerFP}
		if err := config.SaveKnownHosts(khPath, kh); err != nil {
			return err
		}
		fmt.Println("Pinned. Future connects will verify against this fingerprint.")
	} else if pinned.FingerprintSHA256 != peerFP {
		return fmt.Errorf("MITM suspected: fingerprint mismatch for %s\n  expected %s\n  got      %s\nRemove the entry from %s only if you rotated the cert", addr, pinned.FingerprintSHA256, peerFP, khPath)
	}
	return nil
}

// helloHandshake sends HELLO and reads the reply over any transport.
func helloHandshake(fc frameconn.Conn, password string, hello proto.Hello) (frameconn.Conn, *proto.HelloResp, error) {
	ctx := context.Background()
	hello.Password = password
	if err := fc.WriteJSON(ctx, proto.FHello, hello); err != nil {
		fc.Close()
		return nil, nil, err
	}
	var resp proto.HelloResp
	if err := fc.ReadJSON(ctx, proto.FHelloResp, &resp); err != nil {
		fc.Close()
		return nil, nil, err
	}
	if !resp.OK {
		fc.Close()
		msg := resp.Error
		if msg == "" {
			msg = "server refused"
		}
		return nil, nil, fmt.Errorf("%s", msg)
	}
	return fc, &resp, nil
}

// dialWS connects to a ws:// or wss:// URL. For wss, system roots are
// tried first (covers reverse proxies with real certs); on verification
// failure it falls back to TOFU pinning (direct to self-signed daemon).
func dialWS(rawURL, password string, hello proto.Hello) (frameconn.Conn, *proto.HelloResp, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, nil, fmt.Errorf("bad url: %w", err)
	}
	key := u.Host // pin by authority, independent of path

	if u.Scheme == "wss" {
		// Attempt 1: system roots (proxy with real cert).
		if fc, resp, err := tryWS(ctx, rawURL, nil, password, hello); err == nil {
			return fc, resp, nil
		}
		// Attempt 2: TOFU — capture peer fingerprint insecurely, then pin.
		var peerFP string
		insecure := &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS12,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return fmt.Errorf("server presented no certificate")
				}
				peerFP = tlscert.PeerFingerprint(rawCerts[0])
				return nil
			},
		}
		// Probe for the fingerprint with a throwaway dial.
		probeFC, err := frameconn.DialWS(ctx, rawURL, insecure, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("websocket dial: %w", err)
		}
		probeFC.Close()
		if err := checkTOFU(key, peerFP, "host"); err != nil {
			return nil, nil, err
		}
		// Re-dial pinned: verify fingerprint matches on this connection.
		pinned := peerFP
		verifyCfg := &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS12,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return fmt.Errorf("server presented no certificate")
				}
				if got := tlscert.PeerFingerprint(rawCerts[0]); got != pinned {
					return fmt.Errorf("MITM suspected: fingerprint changed mid-handshake")
				}
				return nil
			},
		}
		return tryWS(ctx, rawURL, verifyCfg, password, hello)
	}
	// Plain ws:// — no TLS; password auth still applies at HELLO.
	return tryWS(ctx, rawURL, nil, password, hello)
}

func tryWS(ctx context.Context, rawURL string, tlsCfg *tls.Config, password string, hello proto.Hello) (frameconn.Conn, *proto.HelloResp, error) {
	fc, err := frameconn.DialWS(ctx, rawURL, tlsCfg, nil)
	if err != nil {
		return nil, nil, err
	}
	// Keepalive pings so proxies don't idle-kill sessions.
	pingCtx, stop := context.WithCancel(context.Background())
	fcPing := fc
	go func() {
		frameconn.PingLoop(pingCtx, fcPing, 20*time.Second)
	}()
	conn, resp, err := helloHandshake(fc, password, hello)
	if err != nil {
		stop()
		return nil, nil, err
	}
	// helloHandshake returns fc on success; keep pings alive with the conn.
	_ = conn
	_ = stop // ping loop ends when process exits; per-conn cancel on Close below
	return &pingConn{Conn: fc, stop: stop}, resp, nil
}

// pingConn wraps a WS conn and stops keepalive pings on Close.
type pingConn struct {
	frameconn.Conn
	stop context.CancelFunc
}

func (p *pingConn) Close() error {
	p.stop()
	return p.Conn.Close()
}

// askTrust prompts on /dev/tty when available so it works even when stdin
// is piped (password via pipe, trust answer via terminal). Falls back to
// stdin when no tty exists (fully piped scripts). Leading arg "y" via
// MUXY_AUTO_TRUST=1 accepts without prompting (testing only).
func askTrust(addr, peerFP string) (string, error) {
	fmt.Printf("Unknown host %s fingerprint:\n  SHA256:%s\nAccept and pin? [y/N] ", addr, peerFP)
	if os.Getenv("MUXY_AUTO_TRUST") == "1" {
		fmt.Println("y (MUXY_AUTO_TRUST=1)")
		return "y", nil
	}
	if f, err := os.Open("/dev/tty"); err == nil {
		defer f.Close()
		line, _ := bufio.NewReader(f).ReadString('\n')
		return strings.TrimSpace(strings.ToLower(line)), nil
	}
	line, err := pipedStdin.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("no answer: stdin is piped and /dev/tty unavailable")
	}
	return strings.TrimSpace(strings.ToLower(line)), nil
}

func dialTLS(addr string, peerFP *string) (net.Conn, error) {
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("server presented no certificate")
			}
			*peerFP = tlscert.PeerFingerprint(rawCerts[0])
			return nil
		},
	}
	return tls.Dial("tcp", addr, cfg)
}

// PromptPassword reads a password without echo on a TTY, or one piped
// line in scripts/tests.
func PromptPassword(prompt string) (string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, prompt)
		pw, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return string(pw), nil
	}
	line, err := pipedStdin.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("read password: stdin is not a terminal and no piped input")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// Attach puts the local terminal in raw mode and proxies stdin/stdout to
// the server PTY stream (TCP or WebSocket). Ctrl-] detaches (sends
// FDetach, keeps session).
func Attach(conn frameconn.Conn) error {
	ctx := context.Background()
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return fmt.Errorf("stdin is not a terminal")
	}
	oldState, err := term.MakeRaw(int(os.Stdin.Fd()))
	if err != nil {
		return fmt.Errorf("raw terminal: %w", err)
	}
	defer term.Restore(int(os.Stdin.Fd()), oldState)

	cols, rows, err := term.GetSize(int(os.Stdin.Fd()))
	if err != nil {
		cols, rows = 80, 24
	}
	_ = conn.WriteFrame(ctx, proto.FResize, proto.EncodeResize(cols, rows))

	// Forward resizes.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGWINCH)
	go func() {
		for range sigCh {
			if c, r, err := term.GetSize(int(os.Stdin.Fd())); err == nil {
				_ = conn.WriteFrame(ctx, proto.FResize, proto.EncodeResize(c, r))
			}
		}
	}()
	defer signal.Stop(sigCh)

	done := make(chan struct{}, 2)

	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 8*1024)
		for {
			n, err := os.Stdin.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				// Ctrl-] (0x1D) = detach, keep session alive.
				if idx := indexByte(chunk, 0x1D); idx >= 0 {
					if idx > 0 {
						_ = conn.WriteFrame(ctx, proto.FData, chunk[:idx])
					}
					_ = conn.WriteFrame(ctx, proto.FDetach, nil)
					fmt.Println("\r\n[muxy: detached, session keeps running — `muxy connect` to reattach]")
					return
				}
				if err := conn.WriteFrame(ctx, proto.FData, chunk); err != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	go func() {
		defer func() { done <- struct{}{} }()
		for {
			t, payload, err := conn.ReadFrame(ctx)
			if err != nil {
				fmt.Println("\r\n[muxy: connection closed]")
				return
			}
			switch t {
			case proto.FData:
				if len(payload) > 0 {
					os.Stdout.Write(payload)
				}
			case proto.FExit:
				if len(payload) > 0 {
					fmt.Printf("\r\n[muxy: %s]\r\n", string(payload))
				} else {
					fmt.Println("\r\n[muxy: session ended]")
				}
				return
			}
		}
	}()

	<-done
	return nil
}

func indexByte(b []byte, c byte) int {
	for i, v := range b {
		if v == c {
			return i
		}
	}
	return -1
}

// TermSize returns local terminal size or 80x24.
func TermSize() (cols, rows int, termEnv string) {
	cols, rows = 80, 24
	if term.IsTerminal(int(os.Stdout.Fd())) {
		if c, r, err := term.GetSize(int(os.Stdout.Fd())); err == nil {
			cols, rows = c, r
		}
	}
	termEnv = os.Getenv("TERM")
	if termEnv == "" {
		termEnv = "xterm-256color"
	}
	return cols, rows, termEnv
}
