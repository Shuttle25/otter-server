package tiles

import (
	"container/list"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type key struct{ z, x, y uint32 }

type entry struct {
	k    key
	size int64
}

// Cache keeps map pieces on disk as dir/z/x/y.pbf, at most capBytes in total; the least recently used piece goes
// first. Paths are built only from the numeric z/x/y of a Valid piece. Safe for concurrent use.
type Cache struct {
	dir   string
	cap   int64
	mu    sync.Mutex
	bytes int64
	lru   *list.List // front = most recently used
	idx   map[key]*list.Element
}

const tmpSuffix = ".tmp"

// OpenCache opens (creating if needed) the cache at dir and rebuilds its index from the files there, oldest
// modification first; leftovers of interrupted writes and anything that is not a valid piece file are ignored
// (tmp leftovers removed). If the pieces exceed capBytes, the oldest are removed.
func OpenCache(dir string, capBytes int64) (*Cache, error) {
	if capBytes <= 0 {
		return nil, fmt.Errorf("tiles: cache cap must be positive, got %d", capBytes)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("tiles: cache dir: %w", err)
	}
	// WalkDir does not follow a symlinked root; resolve it so a restart finds the pieces again.
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, fmt.Errorf("tiles: cache dir: %w", err)
	}
	c := &Cache{dir: dir, cap: capBytes, lru: list.New(), idx: map[key]*list.Element{}}
	type found struct {
		e     entry
		mtime time.Time
	}
	var all []found
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == dir {
				return err
			}
			if d != nil && d.IsDir() {
				return fs.SkipDir // one unreadable subdirectory must not stop the node
			}
			return nil
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil // symlinks and other non-regular files are never served
		}
		if strings.HasSuffix(d.Name(), tmpSuffix) {
			_ = os.Remove(p)
			return nil
		}
		k, ok := c.parse(p)
		if !ok {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil // vanished meanwhile
		}
		if fi.Size() == 0 || fi.Size() > MaxPiece {
			_ = os.Remove(p) // a torn or foreign file under our own name
			return nil
		}
		all = append(all, found{entry{k, fi.Size()}, fi.ModTime()})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("tiles: scan cache: %w", err)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].mtime.Before(all[j].mtime) })
	for _, f := range all {
		c.idx[f.e.k] = c.lru.PushFront(&entry{f.e.k, f.e.size})
		c.bytes += f.e.size
	}
	c.mu.Lock()
	c.evictLocked()
	c.mu.Unlock()
	return c, nil
}

// parse maps a file path back to its key; only canonical dir/z/x/y.pbf of a Valid piece match.
func (c *Cache) parse(p string) (key, bool) {
	rel, err := filepath.Rel(c.dir, p)
	if err != nil {
		return key{}, false
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	if len(parts) != 3 || !strings.HasSuffix(parts[2], ".pbf") {
		return key{}, false
	}
	parts[2] = strings.TrimSuffix(parts[2], ".pbf")
	var v [3]uint32
	for i, s := range parts {
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil || strconv.FormatUint(n, 10) != s {
			return key{}, false
		}
		v[i] = uint32(n)
	}
	k := key{v[0], v[1], v[2]}
	if !Valid(k.z, k.x, k.y) || c.path(k) != p {
		return key{}, false
	}
	return k, true
}

func (c *Cache) path(k key) string {
	return filepath.Join(c.dir, strconv.FormatUint(uint64(k.z), 10), strconv.FormatUint(uint64(k.x), 10),
		strconv.FormatUint(uint64(k.y), 10)+".pbf")
}

// Get returns the cached piece and marks it as recently used. A piece removed meanwhile is a miss.
func (c *Cache) Get(z, x, y uint32) ([]byte, bool) {
	if !Valid(z, x, y) {
		return nil, false
	}
	k := key{z, x, y}
	c.mu.Lock()
	el, ok := c.idx[k]
	if ok {
		c.lru.MoveToFront(el)
	}
	c.mu.Unlock()
	if !ok {
		return nil, false
	}
	f, err := os.Open(c.path(k))
	if err != nil {
		return nil, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxPiece+1))
	if err != nil || len(data) == 0 || len(data) > MaxPiece {
		return nil, false
	}
	return data, true
}

// Put checks the piece and stores it atomically (temporary file, then rename), then removes least recently used
// pieces until the cache fits its cap.
func (c *Cache) Put(z, x, y uint32, data []byte) error {
	if !Valid(z, x, y) {
		return fmt.Errorf("%w: %d/%d/%d", ErrBadCoord, z, x, y)
	}
	if err := Check(data); err != nil {
		return err
	}
	size := int64(len(data))
	if size > c.cap {
		return fmt.Errorf("tiles: piece of %d bytes exceeds the cache cap %d", size, c.cap)
	}
	k := key{z, x, y}
	final := c.path(k)
	if err := os.MkdirAll(filepath.Dir(final), 0o700); err != nil {
		return fmt.Errorf("tiles: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(final), filepath.Base(final)+".*"+tmpSuffix)
	if err != nil {
		return fmt.Errorf("tiles: %w", err)
	}
	tmpName := tmp.Name()
	_, werr := tmp.Write(data)
	if werr == nil {
		werr = tmp.Sync()
	}
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("tiles: write piece: %w", werr)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	// rename under the lock so the index and the files never disagree with a concurrent eviction
	if err := os.Rename(tmpName, final); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("tiles: store piece: %w", err)
	}
	if el, ok := c.idx[k]; ok {
		e := el.Value.(*entry)
		c.bytes += size - e.size
		e.size = size
		c.lru.MoveToFront(el)
	} else {
		c.idx[k] = c.lru.PushFront(&entry{k, size})
		c.bytes += size
	}
	c.evictLocked()
	return nil
}

func (c *Cache) evictLocked() {
	for c.bytes > c.cap {
		el := c.lru.Back()
		if el == nil {
			return
		}
		e := el.Value.(*entry)
		// a file that cannot be removed is forgotten anyway: never loop, never serve it again
		_ = os.Remove(c.path(e.k))
		c.lru.Remove(el)
		delete(c.idx, e.k)
		c.bytes -= e.size
	}
}

// Bytes is the total size of the cached pieces.
func (c *Cache) Bytes() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bytes
}
