// Package client dials muxy daemons: TOFU + password + PTY attach.
package client

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"golang.org/x/term"

	"muxy/internal/config"
	"muxy/internal/proto"
	"muxy/internal/tlscert"
)

var pipedStdin = bufio.NewReader(os.Stdin)

// Resolve turns a host alias or raw addr into a dial address, appending the
// default port when missing.
func Resolve(cfg *config.ClientConfig, host string) string {
	if cfg != nil {
		if h, ok := cfg.Hosts[host]; ok && h.Addr != "" {
			return withPort(h.Addr, cfg.Defaults.Port)
		}
	}
	return withPort(host, defaultPort(cfg))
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
func Dial(addr, password string, hello proto.Hello) (net.Conn, *proto.HelloResp, error) {
	khPath, _ := config.KnownHostsPath()
	kh, err := config.LoadKnownHosts(khPath)
	if err != nil {
		return nil, nil, err
	}

	var conn net.Conn
	var peerFP string
	conn, err = dialTLS(addr, &peerFP)
	if err != nil {
		return nil, nil, err
	}

	pinned, known := kh.Hosts[addr]
	if !known {
		answer, err := askTrust(addr, peerFP)
		if err != nil {
			conn.Close()
			return nil, nil, err
		}
		if answer != "y" && answer != "yes" {
			conn.Close()
			return nil, nil, fmt.Errorf("host not trusted, aborted")
		}
		kh.Hosts[addr] = config.KnownHostEntry{FingerprintSHA256: peerFP}
		if err := config.SaveKnownHosts(khPath, kh); err != nil {
			conn.Close()
			return nil, nil, err
		}
		fmt.Println("Pinned. Future connects will verify against this fingerprint.")
	} else if pinned.FingerprintSHA256 != peerFP {
		conn.Close()
		return nil, nil, fmt.Errorf("MITM suspected: fingerprint mismatch for %s\n  expected %s\n  got      %s\nRemove the entry from %s only if you rotated the cert", addr, pinned.FingerprintSHA256, peerFP, khPath)
	}

	hello.Password = password
	if err := proto.WriteJSON(conn, proto.FHello, hello); err != nil {
		conn.Close()
		return nil, nil, err
	}
	var resp proto.HelloResp
	if err := proto.ReadJSON(conn, proto.FHelloResp, &resp); err != nil {
		conn.Close()
		return nil, nil, err
	}
	if !resp.OK {
		conn.Close()
		msg := resp.Error
		if msg == "" {
			msg = "server refused"
		}
		return nil, nil, fmt.Errorf("%s", msg)
	}
	return conn, &resp, nil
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
// the server PTY stream. Ctrl-] detaches (sends FDetach, keeps session).
func Attach(conn net.Conn) error {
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
	_ = proto.WriteFrame(conn, proto.FResize, proto.EncodeResize(cols, rows))

	// Forward resizes.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGWINCH)
	go func() {
		for range sigCh {
			if c, r, err := term.GetSize(int(os.Stdin.Fd())); err == nil {
				_ = proto.WriteFrame(conn, proto.FResize, proto.EncodeResize(c, r))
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
						_ = proto.WriteFrame(conn, proto.FData, chunk[:idx])
					}
					_ = proto.WriteFrame(conn, proto.FDetach, nil)
					fmt.Println("\r\n[muxy: detached, session keeps running — `muxy connect` to reattach]")
					return
				}
				if err := proto.WriteFrame(conn, proto.FData, chunk); err != nil {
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
			t, payload, err := proto.ReadFrame(conn)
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
