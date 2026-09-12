// Package proto defines muxy's TLS wire protocol.
//
// After the TLS handshake the client sends one HELLO frame (JSON auth +
// action header). The server replies with one HELLO_RESP frame. On success
// with action create/connect both sides switch to a raw PTY stream:
//
//	client -> server: DATA (stdin bytes) | RESIZE | DETACH
//	server -> client: DATA (pty bytes)   | EXIT (session ended)
//
// Frame encoding: 1 byte type + 2-byte big-endian length + payload.
// Payloads larger than MaxPayload are chunked by the writer.
package proto

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
)

const MaxPayload = 32 * 1024

type FrameType byte

const (
	FHello     FrameType = 0x10
	FHelloResp FrameType = 0x11
	FData      FrameType = 0x01
	FResize    FrameType = 0x02
	FDetach    FrameType = 0x03
	FExit      FrameType = 0x04
)

// Hello is the first client frame. Password travels inside TLS only.
type Hello struct {
	Password    string   `json:"password"`
	Action      string   `json:"action"` // create|connect|delete|list
	Session     string   `json:"session,omitempty"`
	Harness     string   `json:"harness,omitempty"`
	WorkDir     string   `json:"workdir,omitempty"`
	HarnessArgs []string `json:"harness_args,omitempty"`
	Cols        int      `json:"cols,omitempty"`
	Rows        int      `json:"rows,omitempty"`
	Term        string   `json:"term,omitempty"`
}

// HelloResp is the server reply to Hello.
type HelloResp struct {
	OK       bool          `json:"ok"`
	Error    string        `json:"error,omitempty"`
	Sessions []SessionInfo `json:"sessions,omitempty"`
}

type SessionInfo struct {
	Name     string `json:"name"`
	Harness  string `json:"harness,omitempty"`
	Attached bool   `json:"attached"`
	Created  string `json:"created,omitempty"`
}

// Resize payload is binary: big-endian uint16 cols + uint16 rows.
func EncodeResize(cols, rows int) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint16(b[0:2], uint16(cols))
	binary.BigEndian.PutUint16(b[2:4], uint16(rows))
	return b
}

func DecodeResize(b []byte) (cols, rows int, err error) {
	if len(b) != 4 {
		return 0, 0, fmt.Errorf("bad resize payload (%d bytes)", len(b))
	}
	return int(binary.BigEndian.Uint16(b[0:2])), int(binary.BigEndian.Uint16(b[2:4])), nil
}

func WriteFrame(w io.Writer, t FrameType, payload []byte) error {
	for len(payload) > 0 || true {
		n := len(payload)
		if n > MaxPayload {
			n = MaxPayload
		}
		hdr := []byte{byte(t), 0, 0}
		binary.BigEndian.PutUint16(hdr[1:3], uint16(n))
		if _, err := w.Write(hdr); err != nil {
			return err
		}
		if n > 0 {
			if _, err := w.Write(payload[:n]); err != nil {
				return err
			}
			payload = payload[n:]
		}
		if len(payload) == 0 {
			break
		}
	}
	return nil
}

func WriteJSON(w io.Writer, t FrameType, v any) error {
	b, err := MarshalJSON(v)
	if err != nil {
		return err
	}
	return WriteFrame(w, t, b)
}

// MarshalJSON encodes v for a frame payload.
func MarshalJSON(v any) ([]byte, error) {
	return json.Marshal(v)
}

// UnmarshalJSONAccumulate decodes p, reading more chunks via next() until
// the buffer is valid JSON. next returns the next same-type chunk.
func UnmarshalJSONAccumulate(next func() ([]byte, error), p []byte, v any) error {
	for !json.Valid(p) {
		more, err := next()
		if err != nil {
			return err
		}
		p = append(p, more...)
	}
	if err := json.Unmarshal(p, v); err != nil {
		return fmt.Errorf("protocol error: bad JSON: %w", err)
	}
	return nil
}

func ReadFrame(r io.Reader) (FrameType, []byte, error) {
	hdr := make([]byte, 3)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[1:3]))
	payload := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return FrameType(hdr[0]), payload, nil
}

func ReadJSON(r io.Reader, want FrameType, v any) error {
	t, p, err := ReadFrame(r)
	if err != nil {
		return err
	}
	if t != want {
		return fmt.Errorf("protocol error: got frame %02x, want %02x", byte(t), byte(want))
	}
	// A JSON value may be split across frames by the chunker; accumulate.
	if err := UnmarshalJSONAccumulate(func() ([]byte, error) {
		var more []byte
		t, more, err = ReadFrame(r)
		if err != nil {
			return nil, err
		}
		if t != want {
			return nil, fmt.Errorf("protocol error: split frame interrupted by %02x", byte(t))
		}
		return more, nil
	}, p, v); err != nil {
		return err
	}
	return nil
}
