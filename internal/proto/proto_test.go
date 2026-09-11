package proto

import (
	"bytes"
	"io"
	"testing"
)

func TestHelloRoundtrip(t *testing.T) {
	var buf bytes.Buffer
	in := Hello{Password: "s3cret", Action: "create", Session: "pi-1", Harness: "pi", Cols: 80, Rows: 24}
	if err := WriteJSON(&buf, FHello, in); err != nil {
		t.Fatal(err)
	}
	var out Hello
	if err := ReadJSON(&buf, FHello, &out); err != nil {
		t.Fatal(err)
	}
	if out.Password != in.Password || out.Action != in.Action || out.Session != in.Session || out.Harness != in.Harness || out.Cols != in.Cols || out.Rows != in.Rows {
		t.Fatalf("got %+v want %+v", out, in)
	}
}

func TestChunkedData(t *testing.T) {
	var buf bytes.Buffer
	big := make([]byte, MaxPayload*3+123)
	for i := range big {
		big[i] = byte(i % 251)
	}
	if err := WriteFrame(&buf, FData, big); err != nil {
		t.Fatal(err)
	}
	var got []byte
	for {
		ft, p, err := ReadFrame(&buf)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if ft != FData {
			t.Fatalf("frame type %02x", byte(ft))
		}
		got = append(got, p...)
		if buf.Len() == 0 {
			break
		}
	}
	if !bytes.Equal(got, big) {
		t.Fatal("chunked payload mismatch")
	}
}

func TestResizeCodec(t *testing.T) {
	b := EncodeResize(120, 40)
	c, r, err := DecodeResize(b)
	if err != nil {
		t.Fatal(err)
	}
	if c != 120 || r != 40 {
		t.Fatalf("got %dx%d", c, r)
	}
	if _, _, err := DecodeResize([]byte{1, 2}); err == nil {
		t.Fatal("expected error for short payload")
	}
}
