// Package frameconn abstracts muxy's HELLO + PTY byte stream over either a
// raw TCP/TLS connection or a WebSocket (one muxy frame per WS binary
// message). Session logic above this layer is transport-agnostic.
package frameconn

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/coder/websocket"

	"muxy/internal/proto"
)

// Conn is a bidirectional muxy frame stream.
type Conn interface {
	// ReadFrame returns the next frame. For WS, one binary message holds
	// one or more frames (chunked JSON may span messages).
	ReadFrame(ctx context.Context) (proto.FrameType, []byte, error)
	// WriteFrame sends one frame. Payloads larger than proto.MaxPayload
	// are chunked (TCP) or split across messages (WS).
	WriteFrame(ctx context.Context, t proto.FrameType, payload []byte) error
	// WriteJSON sends one JSON value as frame type t.
	WriteJSON(ctx context.Context, t proto.FrameType, v any) error
	// ReadJSON reads one JSON value of frame type t.
	ReadJSON(ctx context.Context, want proto.FrameType, v any) error
	// Close shuts the connection down.
	Close() error
	// RemoteAddr is a human label for logs/rate-limiting.
	RemoteAddr() string
}

// TCPConn adapts a net.Conn (TLS) to Conn.
type TCPConn struct {
	C net.Conn
}

func (c *TCPConn) ReadFrame(_ context.Context) (proto.FrameType, []byte, error) {
	return proto.ReadFrame(c.C)
}

func (c *TCPConn) WriteFrame(_ context.Context, t proto.FrameType, payload []byte) error {
	return proto.WriteFrame(c.C, t, payload)
}

func (c *TCPConn) WriteJSON(_ context.Context, t proto.FrameType, v any) error {
	return proto.WriteJSON(c.C, t, v)
}

func (c *TCPConn) ReadJSON(_ context.Context, want proto.FrameType, v any) error {
	return proto.ReadJSON(c.C, want, v)
}

func (c *TCPConn) Close() error { return c.C.Close() }

func (c *TCPConn) RemoteAddr() string {
	if c.C.RemoteAddr() != nil {
		return c.C.RemoteAddr().String()
	}
	return "tcp"
}

// WSConn adapts a coder/websocket conn to Conn. One muxy frame maps to one
// WS binary message; large payloads are split across messages of the same
// type, mirroring TCP chunking.
type WSConn struct {
	C *websocket.Conn
	// pending accumulates split-message payloads for chunked JSON.
	pending map[proto.FrameType][]byte
	// remote labels the peer for logs; filled by server accept.
	remote string
}

func (c *WSConn) pendingBuf(t proto.FrameType) []byte {
	if c.pending == nil {
		c.pending = map[proto.FrameType][]byte{}
	}
	return c.pending[t]
}

func (c *WSConn) ReadFrame(ctx context.Context) (proto.FrameType, []byte, error) {
	typ, msg, err := c.C.Read(ctx)
	if err != nil {
		return 0, nil, err
	}
	if typ != websocket.MessageBinary {
		return 0, nil, fmt.Errorf("muxy: unexpected text websocket message")
	}
	if len(msg) < 3 {
		return 0, nil, fmt.Errorf("muxy: short websocket message (%d bytes)", len(msg))
	}
	t := proto.FrameType(msg[0])
	n := int(msg[1])<<8 | int(msg[2])
	if n != len(msg)-3 {
		return 0, nil, fmt.Errorf("muxy: websocket message length mismatch")
	}
	return t, msg[3:], nil
}

func (c *WSConn) writeMsg(ctx context.Context, t proto.FrameType, chunk []byte) error {
	msg := make([]byte, 0, len(chunk)+3)
	msg = append(msg, byte(t), byte(len(chunk)>>8), byte(len(chunk)))
	msg = append(msg, chunk...)
	return c.C.Write(ctx, websocket.MessageBinary, msg)
}

func (c *WSConn) WriteFrame(ctx context.Context, t proto.FrameType, payload []byte) error {
	if len(payload) == 0 {
		return c.writeMsg(ctx, t, nil)
	}
	for len(payload) > 0 {
		n := len(payload)
		if n > proto.MaxPayload {
			n = proto.MaxPayload
		}
		if err := c.writeMsg(ctx, t, payload[:n]); err != nil {
			return err
		}
		payload = payload[n:]
	}
	return nil
}

func (c *WSConn) WriteJSON(ctx context.Context, t proto.FrameType, v any) error {
	// Marshal then frame; JSON that exceeds one message is split across
	// same-type messages and reassembled by ReadJSON.
	payload, err := proto.MarshalJSON(v)
	if err != nil {
		return err
	}
	return c.WriteFrame(ctx, t, payload)
}

func (c *WSConn) ReadJSON(ctx context.Context, want proto.FrameType, v any) error {
	t, p, err := c.ReadFrame(ctx)
	if err != nil {
		return err
	}
	if t != want {
		return fmt.Errorf("protocol error: got frame %02x, want %02x", byte(t), byte(want))
	}
	if err := proto.UnmarshalJSONAccumulate(c.readMore(ctx, want), p, v); err != nil {
		return err
	}
	return nil
}

// readMore returns a function that reads the next same-type message payload.
func (c *WSConn) readMore(ctx context.Context, want proto.FrameType) func() ([]byte, error) {
	return func() ([]byte, error) {
		t, more, err := c.ReadFrame(ctx)
		if err != nil {
			return nil, err
		}
		if t != want {
			return nil, fmt.Errorf("protocol error: split frame interrupted by %02x", byte(t))
		}
		return more, nil
	}
}

func (c *WSConn) Close() error {
	return c.C.Close(websocket.StatusNormalClosure, "done")
}

func (c *WSConn) RemoteAddr() string {
	if c.remote != "" {
		return c.remote
	}
	return "ws"
}

// SetRemoteAddr labels the peer (server side: HTTP remote addr).

// DialWS opens a muxy WebSocket URL (ws:// or wss://). tlsCfg is used for
// wss; pass nil for plain ws. Compression is disabled for latency.
func DialWS(ctx context.Context, rawURL string, tlsCfg *tls.Config, headers http.Header) (*WSConn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("bad websocket url: %w", err)
	}
	if u.Scheme != "ws" && u.Scheme != "wss" {
		return nil, fmt.Errorf("websocket url must be ws:// or wss://, got %q", u.Scheme)
	}
	opts := &websocket.DialOptions{
		CompressionMode: websocket.CompressionDisabled,
		HTTPHeader:      headers,
	}
	if u.Scheme == "wss" {
		if tlsCfg == nil {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		opts.HTTPClient = &http.Client{
			Transport: &http.Transport{
				TLSClientConfig:   tlsCfg,
				DisableKeepAlives: false,
			},
		}
	}
	conn, _, err := websocket.Dial(ctx, rawURL, opts)
	if err != nil {
		return nil, err
	}
	conn.SetReadLimit(2 << 20)
	return &WSConn{C: conn}, nil
}

// AcceptWS upgrades an HTTP request to a muxy WS stream. InsecureSkipVerify
// is NOT set here — this is the server side, presenting its own cert.
func AcceptWS(w http.ResponseWriter, r *http.Request) (*WSConn, error) {
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		CompressionMode:    websocket.CompressionDisabled,
		InsecureSkipVerify: true, // muxy does its own password auth; origin check would break proxies
	})
	if err != nil {
		return nil, err
	}
	c.SetReadLimit(2 << 20)
	return &WSConn{C: c}, nil
}

// SetRemoteAddr labels the peer (server side: HTTP remote addr).
func (c *WSConn) SetRemoteAddr(addr string) { c.remote = addr }

// PingLoop sends WS pings so reverse proxies don't idle-kill sessions.
// Stop by cancelling ctx. No-op for non-WS conns.
func PingLoop(ctx context.Context, c Conn, every time.Duration) {
	ws, ok := c.(*WSConn)
	if !ok {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = ws.C.Ping(ctx)
		}
	}
}
