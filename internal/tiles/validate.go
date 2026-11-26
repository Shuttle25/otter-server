// Package tiles serves vector map pieces to phones (M11, D141).
package tiles

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
)

const (
	MaxZoom     = 14
	MaxPiece    = 1 << 20 // bytes as stored and sent
	MaxUnzipped = 8 << 20
)

var (
	ErrBadPiece = errors.New("bad map piece")
	ErrBadCoord = errors.New("bad map piece coordinates")
)

// Valid reports whether z/x/y names a piece of the web-mercator pyramid we serve.
func Valid(z, x, y uint32) bool { return z <= MaxZoom && x < 1<<z && y < 1<<z }

// Check refuses empty, oversized or broken pieces before they are cached or sent. A gzip piece must decompress
// completely to at most MaxUnzipped bytes.
func Check(data []byte) error {
	if len(data) == 0 || len(data) > MaxPiece {
		return fmt.Errorf("%w: %d bytes", ErrBadPiece, len(data))
	}
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return fmt.Errorf("%w: %v", ErrBadPiece, err)
		}
		n, err := io.Copy(io.Discard, io.LimitReader(zr, MaxUnzipped+1))
		if err != nil || n > MaxUnzipped {
			return fmt.Errorf("%w: gzip", ErrBadPiece)
		}
	}
	return nil
}
