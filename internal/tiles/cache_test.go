package tiles

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func piece(n int) []byte { b := make([]byte, n); b[0] = 0x1a; return b } // plain (not gzip) MVT-like bytes

func TestCachePutGet(t *testing.T) {
	c, err := OpenCache(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Put(3, 1, 2, piece(100)); err != nil {
		t.Fatal(err)
	}
	got, ok := c.Get(3, 1, 2)
	if !ok || len(got) != 100 {
		t.Fatalf("got %d %v", len(got), ok)
	}
	if _, ok := c.Get(3, 2, 2); ok {
		t.Fatal("phantom piece")
	}
	// overwrite keeps one entry with the new size
	if err := c.Put(3, 1, 2, piece(50)); err != nil {
		t.Fatal(err)
	}
	if got, _ := c.Get(3, 1, 2); len(got) != 50 || c.Bytes() != 50 {
		t.Fatalf("overwrite: %d bytes, cache %d", len(got), c.Bytes())
	}
}

func TestCacheEvictsLeastRecentlyUsed(t *testing.T) {
	c, _ := OpenCache(t.TempDir(), 1000)
	_ = c.Put(1, 0, 0, piece(400))
	_ = c.Put(1, 0, 1, piece(400))
	c.Get(1, 0, 0) // touch: 0/0 is now newer than 0/1
	_ = c.Put(1, 1, 0, piece(400))
	if _, ok := c.Get(1, 0, 1); ok {
		t.Fatal("least recently used piece kept")
	}
	if _, ok := c.Get(1, 0, 0); !ok {
		t.Fatal("recently used piece evicted")
	}
	if c.Bytes() > 1000 {
		t.Fatalf("cache %d > cap", c.Bytes())
	}
}

func TestCacheStaysUnderCap(t *testing.T) {
	dir := t.TempDir()
	c, _ := OpenCache(dir, 5000)
	for i := uint32(0); i < 200; i++ {
		if err := c.Put(10, i, i, piece(100+int(i))); err != nil {
			t.Fatal(err)
		}
		if c.Bytes() > 5000 {
			t.Fatalf("cache %d > cap after %d puts", c.Bytes(), i)
		}
	}
	if disk := diskBytes(t, dir); disk != c.Bytes() {
		t.Fatalf("disk %d != index %d", disk, c.Bytes())
	}
}

func TestCacheRefusesPieceLargerThanCap(t *testing.T) {
	c, _ := OpenCache(t.TempDir(), 100)
	if err := c.Put(1, 0, 0, piece(101)); err == nil {
		t.Fatal("stored a piece larger than the cache")
	}
	if c.Bytes() != 0 {
		t.Fatal("bytes counted")
	}
}

func TestCacheReopenKeepsPieces(t *testing.T) {
	dir := t.TempDir()
	c, _ := OpenCache(dir, 1<<20)
	_ = c.Put(14, 9000, 5000, piece(10))
	c2, err := OpenCache(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c2.Get(14, 9000, 5000); !ok || c2.Bytes() != 10 {
		t.Fatal("index not rebuilt")
	}
}

func TestCacheReopenOrdersByMtimeAndAppliesCap(t *testing.T) {
	dir := t.TempDir()
	c, _ := OpenCache(dir, 1<<20)
	_ = c.Put(2, 0, 0, piece(400))
	_ = c.Put(2, 0, 1, piece(400))
	_ = c.Put(2, 0, 2, piece(400))
	old := time.Now().Add(-time.Hour)
	// 0/1 oldest, then 0/0, then 0/2
	_ = os.Chtimes(filepath.Join(dir, "2", "0", "1.pbf"), old, old)
	_ = os.Chtimes(filepath.Join(dir, "2", "0", "0.pbf"), old.Add(time.Minute), old.Add(time.Minute))
	c2, err := OpenCache(dir, 1000) // a lower cap now: the oldest goes
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c2.Get(2, 0, 1); ok {
		t.Fatal("oldest piece kept over the cap")
	}
	if _, err := os.Stat(filepath.Join(dir, "2", "0", "1.pbf")); !os.IsNotExist(err) {
		t.Fatal("evicted file still on disk")
	}
	if c2.Bytes() != 800 {
		t.Fatalf("bytes %d", c2.Bytes())
	}
	// 0/0 is older than 0/2, so it goes first next
	_ = c2.Put(2, 1, 0, piece(300))
	if _, ok := c2.Get(2, 0, 0); ok {
		t.Fatal("mtime order not kept")
	}
	if _, ok := c2.Get(2, 0, 2); !ok {
		t.Fatal("newest piece evicted")
	}
}

func TestCacheReopenIgnoresStrangers(t *testing.T) {
	dir := t.TempDir()
	c, _ := OpenCache(dir, 1<<20)
	_ = c.Put(3, 1, 1, piece(10))
	mk := func(rel string, n int) {
		p := filepath.Join(dir, rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, make([]byte, n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mk("3/1/2.pbf.123.tmp", 10) // leftover of a crashed write: removed
	mk("3/1/03.pbf", 10)        // not canonical
	mk("3/9/1.pbf", 10)         // x out of range for z=3
	mk("15/0/0.pbf", 10)        // z too big
	mk("3/1/4.pbf", 0)          // empty piece
	mk("3/1/5.pbf", MaxPiece+1) // oversized piece
	mk("3/1/note.txt", 10)
	mk("x/1/1.pbf", 10)
	_ = os.Symlink(filepath.Join(dir, "3", "1", "1.pbf"), filepath.Join(dir, "3", "1", "6.pbf"))
	c2, err := OpenCache(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if c2.Bytes() != 10 {
		t.Fatalf("bytes %d, want only the real piece", c2.Bytes())
	}
	for _, k := range [][3]uint32{{3, 1, 2}, {3, 1, 3}, {3, 1, 4}, {3, 1, 5}, {3, 1, 6}} {
		if _, ok := c2.Get(k[0], k[1], k[2]); ok {
			t.Errorf("stranger %v served", k)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "3/1/2.pbf.123.tmp")); !os.IsNotExist(err) {
		t.Error("tmp leftover not removed")
	}
}

func TestCacheThroughSymlinkedDir(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	c, err := OpenCache(link, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Put(5, 3, 4, piece(123))
	_ = c.Put(5, 3, 5, piece(77))
	c2, err := OpenCache(link, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if c2.Bytes() != c.Bytes() || c2.Bytes() != 200 {
		t.Fatalf("reopened through symlink: %d bytes, want %d", c2.Bytes(), c.Bytes())
	}
	if _, ok := c2.Get(5, 3, 4); !ok {
		t.Fatal("piece lost through symlink")
	}
}

func TestCacheOpenSkipsUnreadableDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	dir := t.TempDir()
	c, _ := OpenCache(dir, 1<<20)
	_ = c.Put(3, 1, 1, piece(10))
	_ = c.Put(3, 2, 1, piece(20))
	bad := filepath.Join(dir, "3", "2")
	if err := os.Chmod(bad, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(bad, 0o700)
	c2, err := OpenCache(dir, 1<<20)
	if err != nil {
		t.Fatalf("one unreadable subdirectory stopped the open: %v", err)
	}
	if _, ok := c2.Get(3, 1, 1); !ok || c2.Bytes() != 10 {
		t.Fatalf("readable piece lost: %d bytes", c2.Bytes())
	}
}

func TestCacheRefusesBadPieces(t *testing.T) {
	c, _ := OpenCache(t.TempDir(), 1<<20)
	for _, bad := range [][]byte{nil, make([]byte, MaxPiece+1), {0x1f, 0x8b, 0, 0}} {
		if err := c.Put(1, 0, 0, bad); !errors.Is(err, ErrBadPiece) {
			t.Errorf("accepted %d bytes: %v", len(bad), err)
		}
	}
	if c.Bytes() != 0 {
		t.Fatal("bad piece stored")
	}
}

func TestCacheRefusesBadCoordinates(t *testing.T) {
	dir := t.TempDir()
	c, _ := OpenCache(dir, 1<<20)
	for _, k := range [][3]uint32{{15, 0, 0}, {2, 4, 0}, {2, 0, 4}} {
		if err := c.Put(k[0], k[1], k[2], piece(10)); !errors.Is(err, ErrBadCoord) {
			t.Errorf("Put %v: %v", k, err)
		}
		if _, ok := c.Get(k[0], k[1], k[2]); ok {
			t.Errorf("Get %v hit", k)
		}
	}
	if diskBytes(t, dir) != 0 {
		t.Fatal("wrote files for bad coordinates")
	}
}

func TestCacheConcurrent(t *testing.T) {
	dir := t.TempDir()
	c, _ := OpenCache(dir, 20000)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				x := uint32((g*7 + i) % 64)
				if err := c.Put(6, x, x, piece(300+i)); err != nil {
					t.Error(err)
					return
				}
				if b, ok := c.Get(6, x, (x+1)%64); ok && len(b) < 300 {
					t.Errorf("short read %d", len(b))
				}
			}
		}(g)
	}
	wg.Wait()
	if c.Bytes() > 20000 {
		t.Fatalf("cache %d > cap", c.Bytes())
	}
	if disk := diskBytes(t, dir); disk != c.Bytes() {
		t.Fatalf("disk %d != index %d", disk, c.Bytes())
	}
}

func diskBytes(t *testing.T, dir string) int64 {
	t.Helper()
	var n int64
	err := filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if fi.Mode().IsRegular() {
			n += fi.Size()
		}
		return nil
	})
	if err != nil {
		t.Fatal(fmt.Errorf("walk: %w", err))
	}
	return n
}
