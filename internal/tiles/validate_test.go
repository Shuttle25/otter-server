package tiles

import (
	"bytes"
	"compress/gzip"
	"errors"
	"testing"
)

func gz(t *testing.T, raw []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestValid(t *testing.T) {
	for _, c := range []struct {
		z, x, y uint32
		ok      bool
	}{
		{0, 0, 0, true}, {0, 1, 0, false}, {0, 0, 1, false},
		{1, 1, 1, true}, {1, 2, 0, false},
		{14, 16383, 16383, true}, {14, 16384, 0, false}, {14, 0, 16384, false},
		{15, 0, 0, false}, {31, 0, 0, false}, {32, 0, 0, false}, {1 << 31, 0, 0, false},
	} {
		if got := Valid(c.z, c.x, c.y); got != c.ok {
			t.Errorf("Valid(%d,%d,%d) = %v", c.z, c.x, c.y, got)
		}
	}
}

func TestCheck(t *testing.T) {
	good := [][]byte{{0x1a}, make([]byte, MaxPiece), gz(t, []byte("layer")), gz(t, make([]byte, MaxUnzipped))}
	for _, g := range good {
		if err := Check(g); err != nil {
			t.Errorf("refused %d bytes: %v", len(g), err)
		}
	}
	trunc := gz(t, bytes.Repeat([]byte("abc"), 1000))
	bad := [][]byte{
		nil, {}, make([]byte, MaxPiece+1),
		{0x1f, 0x8b, 0, 0},                 // broken gzip header
		trunc[:len(trunc)-6],               // truncated stream
		gz(t, make([]byte, MaxUnzipped+1)), // gzip bomb: unzips past the cap
	}
	for _, b := range bad {
		if err := Check(b); !errors.Is(err, ErrBadPiece) {
			t.Errorf("accepted %d bytes: %v", len(b), err)
		}
	}
}
