package service

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ottermsg/server/internal/tiles"
)

type fakePeers struct {
	calls atomic.Int32
	data  []byte
	err   error
}

func (p *fakePeers) FetchTile(context.Context, uint32, uint32, uint32) ([]byte, error) {
	p.calls.Add(1)
	return p.data, p.err
}

func tileCache(t *testing.T) *tiles.Cache {
	c, err := tiles.OpenCache(t.TempDir(), 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func countingUpstream(t *testing.T, body []byte) (*tiles.Upstream, *atomic.Int32) {
	var hits atomic.Int32
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if body == nil {
			http.NotFound(w, r)
			return
		}
		w.Write(body)
	}))
	t.Cleanup(up.Close)
	return tiles.NewUpstream(up.URL+"/{z}/{x}/{y}", up.Client()), &hits
}

// D141: cache, then the node's own upstream; peers are never asked when an upstream is configured.
func TestTilesSourceOrderUpstream(t *testing.T) {
	f := newFx(t)
	up, hits := countingUpstream(t, []byte{0x1a, 9})
	peers := &fakePeers{data: []byte{0x1a, 7}}
	f.svc.Tiles = &Tiles{Cache: tileCache(t), Upstream: up, Peers: peers}
	ctx, u := context.Background(), r16()
	for range 2 {
		b, err := f.svc.TilesGet(ctx, u, 3, 1, 1)
		if err != nil || string(b) != string([]byte{0x1a, 9}) {
			t.Fatal(b, err)
		}
	}
	tl := f.svc.Tiles
	if hits.Load() != 1 || peers.calls.Load() != 0 {
		t.Fatalf("upstream hits %d, peer calls %d", hits.Load(), peers.calls.Load())
	}
	if tl.Served.Load() != 2 || tl.Hits.Load() != 1 || tl.FromUpstream.Load() != 1 || tl.FromPeers.Load() != 0 {
		t.Fatalf("counters %d/%d/%d/%d", tl.Served.Load(), tl.Hits.Load(), tl.FromUpstream.Load(), tl.FromPeers.Load())
	}
	// upstream lacks the piece: NOT_FOUND, still no peers
	missing, _ := countingUpstream(t, nil)
	tl.Upstream = missing
	if _, err := f.svc.TilesGet(ctx, u, 4, 2, 2); !errors.Is(err, ErrNotFound) || peers.calls.Load() != 0 {
		t.Fatalf("%v, peer calls %d", err, peers.calls.Load())
	}
}

func TestTilesSourceOrderPeers(t *testing.T) {
	f := newFx(t)
	peers := &fakePeers{data: []byte{0x1a, 7}}
	f.svc.Tiles = &Tiles{Cache: tileCache(t), Peers: peers}
	ctx, u := context.Background(), r16()
	for range 2 {
		if b, err := f.svc.TilesGet(ctx, u, 5, 3, 4); err != nil || len(b) != 2 {
			t.Fatal(b, err)
		}
	}
	tl := f.svc.Tiles
	if peers.calls.Load() != 1 || tl.FromPeers.Load() != 1 || tl.Hits.Load() != 1 || tl.Served.Load() != 2 {
		t.Fatalf("peer calls %d, counters %d/%d/%d", peers.calls.Load(), tl.FromPeers.Load(), tl.Hits.Load(), tl.Served.Load())
	}
	peers.data, peers.err = nil, tiles.ErrMissing
	if _, err := f.svc.TilesGet(ctx, u, 5, 3, 5); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	// a broken piece from a peer is not cached and not served
	peers.data, peers.err = []byte{0x1f, 0x8b, 1}, nil
	if _, err := f.svc.TilesGet(ctx, u, 5, 3, 6); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, ok := tl.Cache.Get(5, 3, 6); ok {
		t.Fatal("broken piece cached")
	}
}

func TestTilesErrors(t *testing.T) {
	f := newFx(t)
	ctx, u := context.Background(), r16()
	if _, err := f.svc.TilesGet(ctx, u, 1, 0, 0); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	f.svc.Tiles = &Tiles{Cache: tileCache(t)} // no upstream, no peers
	if _, err := f.svc.TilesGet(ctx, u, 1, 0, 0); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	for _, c := range [][3]uint32{{15, 0, 0}, {2, 4, 0}, {2, 0, 4}} {
		if _, err := f.svc.TilesGet(ctx, u, c[0], c[1], c[2]); !errors.Is(err, ErrInvalid) {
			t.Fatal(c, err)
		}
	}
	f.svc.Tiles.Peers = &fakePeers{err: tiles.ErrBusy}
	if _, err := f.svc.TilesGet(ctx, u, 1, 0, 0); !errors.Is(err, ErrRetryLater) {
		t.Fatal(err)
	}
	// error texts may be logged by callers: never the coordinates (z14 pins a user's area)
	f.svc.Tiles.Peers = &fakePeers{err: errors.New("peer said 13/4567/2345")}
	_, err := f.svc.TilesGet(ctx, u, 13, 4567, 2345)
	if !errors.Is(err, ErrNotFound) || strings.Contains(err.Error(), "4567") || strings.Contains(err.Error(), "2345") {
		t.Fatal(err)
	}
	if _, err := f.svc.TilesGet(ctx, u, 14, 9999, 99999); err == nil || strings.Contains(err.Error(), "99999") {
		t.Fatal(err)
	}
}

func TestTilesQuotaPerAccount(t *testing.T) {
	f := newFx(t)
	now := time.Unix(1_800_000_000, 0)
	f.svc.Now = func() time.Time { return now }
	f.svc.Tiles = &Tiles{Cache: tileCache(t)}
	if err := f.svc.Tiles.Cache.Put(2, 1, 1, []byte{0x1a, 1}); err != nil {
		t.Fatal(err)
	}
	ctx, anna, boris := context.Background(), r16(), r16()
	for i := range TilesPerMinute {
		if _, err := f.svc.TilesGet(ctx, anna, 2, 1, 1); err != nil {
			t.Fatal(i, err)
		}
	}
	if _, err := f.svc.TilesGet(ctx, anna, 2, 1, 1); !errors.Is(err, ErrQuota) {
		t.Fatal(err)
	}
	if _, err := f.svc.TilesGet(ctx, boris, 2, 1, 1); err != nil {
		t.Fatal("other account limited:", err)
	}
	now = now.Add(time.Minute)
	if _, err := f.svc.TilesGet(ctx, anna, 2, 1, 1); err != nil {
		t.Fatal("after a minute:", err)
	}
}

// Local answers peers: cache, then the node's own upstream, never other peers (D141).
func TestTilesLocal(t *testing.T) {
	peers := &fakePeers{data: []byte{0x1a, 7}}
	tl := &Tiles{Cache: tileCache(t), Peers: peers}
	ctx := context.Background()
	if _, err := tl.Local(ctx, 3, 1, 1); !errors.Is(err, tiles.ErrMissing) || peers.calls.Load() != 0 {
		t.Fatalf("%v, peer calls %d", err, peers.calls.Load())
	}
	up, hits := countingUpstream(t, []byte{0x1a, 9})
	tl.Upstream = up
	for range 2 {
		if b, err := tl.Local(ctx, 3, 1, 1); err != nil || len(b) != 2 {
			t.Fatal(b, err)
		}
	}
	if hits.Load() != 1 || peers.calls.Load() != 0 {
		t.Fatalf("upstream hits %d, peer calls %d", hits.Load(), peers.calls.Load())
	}
	// any other failure is the plain sentinel: raw errors could carry the piece's path
	broken := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer broken.Close()
	tl.Upstream = tiles.NewUpstream(broken.URL+"/{z}/{x}/{y}", broken.Client())
	if _, err := tl.Local(ctx, 13, 4567, 2345); err != tiles.ErrMissing {
		t.Fatalf("%v", err)
	}
	tl.Upstream = up
	// counters are for phones only
	if tl.Served.Load() != 0 || tl.FromUpstream.Load() != 0 {
		t.Fatal("Local counted as served")
	}
}
