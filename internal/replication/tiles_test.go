package replication

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	pb "ottermsg/server/internal/proto/otterv1"
	"ottermsg/server/internal/tiles"
)

type fakeSource struct {
	data  []byte
	err   error
	calls *atomic.Int32
}

func (f fakeSource) Local(ctx context.Context, z, x, y uint32) ([]byte, error) {
	f.calls.Add(1)
	return f.data, f.err
}

func TestPeerTileFetched(t *testing.T) {
	m := newMesh(t, 2, false)
	var calls atomic.Int32
	m.nodes[1].repl.Tiles = fakeSource{data: []byte{0x1a, 7}, calls: &calls}
	m.start()
	eventually(t, "peers connected", func() bool { return m.nodes[0].repl.reg.has(m.nodes[1].id) })
	b, err := m.nodes[0].repl.FetchTile(context.Background(), 4, 2, 3)
	if err != nil || !bytes.Equal(b, []byte{0x1a, 7}) {
		t.Fatalf("%v %v", b, err)
	}
}

func TestPeerTileMissingAndInvalid(t *testing.T) {
	m := newMesh(t, 2, false)
	var calls atomic.Int32
	m.nodes[1].repl.Tiles = fakeSource{err: tiles.ErrMissing, calls: &calls}
	m.start()
	eventually(t, "peers connected", func() bool { return m.nodes[0].repl.reg.has(m.nodes[1].id) })
	if _, err := m.nodes[0].repl.FetchTile(context.Background(), 4, 2, 3); !errors.Is(err, tiles.ErrMissing) {
		t.Fatal(err)
	}
	if _, err := m.nodes[0].repl.FetchTile(context.Background(), 15, 0, 0); !errors.Is(err, tiles.ErrMissing) {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("invalid z reached the source: %d calls", calls.Load())
	}
}

func TestPeerTileNoSource(t *testing.T) {
	m := newMesh(t, 2, false) // node 1 has no Tiles source
	m.start()
	eventually(t, "peers connected", func() bool { return m.nodes[0].repl.reg.has(m.nodes[1].id) })
	start := time.Now()
	if _, err := m.nodes[0].repl.FetchTile(context.Background(), 4, 2, 3); !errors.Is(err, tiles.ErrMissing) {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("missing took %s", d)
	}
}

func TestPeerTileNoPeers(t *testing.T) {
	m := newMesh(t, 1, false)
	if _, err := m.nodes[0].repl.FetchTile(context.Background(), 4, 2, 3); !errors.Is(err, tiles.ErrMissing) {
		t.Fatal(err)
	}
}

// A busy peer (every serve slot taken) answers "missing" at once instead of queueing the request.
func TestPeerTileBusy(t *testing.T) {
	m := newMesh(t, 2, false)
	var calls atomic.Int32
	m.nodes[1].repl.Tiles = fakeSource{data: []byte{0x1a, 7}, calls: &calls}
	m.start()
	eventually(t, "peers connected", func() bool {
		return m.nodes[0].repl.reg.has(m.nodes[1].id) && m.nodes[1].repl.reg.has(m.nodes[0].id)
	})
	s := m.nodes[1].repl.reg.get(m.nodes[0].id)
	for i := 0; i < cap(s.serveSem); i++ {
		s.serveSem <- struct{}{}
	}
	defer func() {
		for i := 0; i < cap(s.serveSem); i++ {
			<-s.serveSem
		}
	}()
	start := time.Now()
	if _, err := m.nodes[0].repl.FetchTile(context.Background(), 4, 2, 3); !errors.Is(err, tiles.ErrMissing) {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second || calls.Load() != 0 {
		t.Fatalf("busy peer: %s, %d calls", d, calls.Load())
	}
}

// dialAsPeer dials node mi of m as node pi (it holds pi's real node key) and returns the raw connection.
func dialAsPeer(t *testing.T, ctx context.Context, m *mesh, mi, pi int) *websocket.Conn {
	t.Helper()
	a, p := m.nodes[mi], m.nodes[pi]
	var aInfo *pb.NodeInfo
	for _, n := range p.svc.CurrentManifest().Nodes {
		if bytes.Equal(n.NodeId, a.id) {
			aInfo = n
		}
	}
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(a.srv.URL, "http")+"/x/peer", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.CloseNow() })
	c.SetReadLimit(maxFrame)
	if err := p.repl.dialHandshake(ctx, c, aInfo); err != nil {
		t.Fatal(err)
	}
	eventually(t, "fake session registered", func() bool { return a.repl.reg.has(p.id) })
	return c
}

// nextTileGet reads frames until the node asks for a piece.
func nextTileGet(t *testing.T, ctx context.Context, c *websocket.Conn) *pb.PeerTileGet {
	t.Helper()
	for {
		f, _, err := readFrame(ctx, c)
		if err != nil {
			t.Fatalf("waiting for PeerTileGet: %v", err)
		}
		if g := f.GetTileGet(); g != nil {
			return g
		}
	}
}

func brokenGzip() []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write(bytes.Repeat([]byte("otter"), 1000))
	zw.Close()
	return b.Bytes()[:b.Len()/2] // truncated stream
}

type fetchResult struct {
	data []byte
	err  error
}

// A hostile peer answers a piece request with an unknown req, an oversized piece, a broken gzip piece: the asker
// returns an error, keeps the session, and still answers the peer's queries; invalid coordinates never reach the source.
func TestHostilePeerTile(t *testing.T) {
	m := newMesh(t, 2, false) // not started: the only session on node 0 is the fake one
	a := m.nodes[0]
	var calls atomic.Int32
	a.repl.Tiles = fakeSource{data: []byte{0x1a, 7}, calls: &calls}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := dialAsPeer(t, ctx, m, 0, 1)

	for _, bad := range [][]byte{make([]byte, tiles.MaxPiece+1), brokenGzip()} {
		res := make(chan fetchResult, 1)
		go func() { d, err := a.repl.FetchTile(ctx, 4, 2, 3); res <- fetchResult{d, err} }()
		g := nextTileGet(t, ctx, c)
		if g.Z != 4 || g.X != 2 || g.Y != 3 {
			t.Fatalf("asked %+v", g)
		}
		if err := writeFrame(ctx, c, tileFrame(g.Req+1000, []byte{0x1a, 9})); err != nil { // unknown req: ignored
			t.Fatal(err)
		}
		if err := writeFrame(ctx, c, tileFrame(g.Req, bad)); err != nil {
			t.Fatal(err)
		}
		r := <-res
		if r.err == nil || r.data != nil {
			t.Fatalf("hostile %d-byte answer accepted: %v %v", len(bad), r.data, r.err)
		}
	}

	ask := func(f *pb.PeerFrame, match func(*pb.PeerFrame) bool) *pb.PeerFrame {
		t.Helper()
		if err := writeFrame(ctx, c, f); err != nil {
			t.Fatal(err)
		}
		for {
			g, _, err := readFrame(ctx, c)
			if err != nil {
				t.Fatalf("session closed: %v", err)
			}
			if match(g) {
				return g
			}
		}
	}
	h := ask(&pb.PeerFrame{Kind: &pb.PeerFrame_HoldsQuery{HoldsQuery: &pb.PeerHoldsQuery{Req: 7, RecordKey: make([]byte, 16)}}},
		func(f *pb.PeerFrame) bool { return f.GetHolds() != nil && f.GetHolds().Req == 7 })
	if h.GetHolds().Held {
		t.Fatal("holds an unknown record")
	}
	// serving side: invalid coordinates are "missing" without reaching the source; valid ones are served
	for i, q := range []*pb.PeerTileGet{{Req: 8, Z: 15}, {Req: 9, Z: 4, X: 16}, {Req: 10, Z: 2, Y: 4}} {
		r := ask(&pb.PeerFrame{Kind: &pb.PeerFrame_TileGet{TileGet: q}},
			func(f *pb.PeerFrame) bool { return f.GetTile() != nil && f.GetTile().Req == q.Req })
		if !r.GetTile().Missing || r.GetTile().Data != nil {
			t.Fatalf("invalid %d answered %+v", i, r.GetTile())
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("invalid coordinates reached the source: %d", calls.Load())
	}
	r := ask(&pb.PeerFrame{Kind: &pb.PeerFrame_TileGet{TileGet: &pb.PeerTileGet{Req: 11, Z: 4, X: 2, Y: 3}}},
		func(f *pb.PeerFrame) bool { return f.GetTile() != nil && f.GetTile().Req == 11 })
	if r.GetTile().Missing || !bytes.Equal(r.GetTile().Data, []byte{0x1a, 7}) {
		t.Fatalf("valid request answered %+v", r.GetTile())
	}
	if !a.repl.reg.has(m.nodes[1].id) {
		t.Fatal("session dropped")
	}
}

// With one hostile and one honest peer, the asker skips the bad answer and returns the honest piece.
func TestPeerTileNextPeerAfterHostile(t *testing.T) {
	m := newMesh(t, 3, false) // not started: node 0 has only the two fake sessions
	a := m.nodes[0]
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	bad := dialAsPeer(t, ctx, m, 0, 1)
	good := dialAsPeer(t, ctx, m, 0, 2)
	answer := func(c *websocket.Conn, data []byte) {
		for {
			f, _, err := readFrame(ctx, c)
			if err != nil {
				return
			}
			if g := f.GetTileGet(); g != nil {
				writeFrame(ctx, c, tileFrame(g.Req, data))
			}
		}
	}
	go answer(bad, make([]byte, tiles.MaxPiece+1))
	go answer(good, []byte{0x1a, 5})
	for i := 0; i < 3; i++ {
		a.repl.lastTile.set(nil, m.nodes[1].id) // the hostile peer is always asked first
		d, err := a.repl.FetchTile(ctx, 4, 2, 3)
		if err != nil || !bytes.Equal(d, []byte{0x1a, 5}) {
			t.Fatalf("try %d: %v %v", i, d, err)
		}
	}
}

// shortTileTimes shrinks the piece timeouts for one test (tests in this package don't run in parallel).
func shortTileTimes(t *testing.T, fetch, peer time.Duration) {
	t.Helper()
	f, p := tileFetchTimeout, peerTileTimeout
	tileFetchTimeout, peerTileTimeout = fetch, peer
	t.Cleanup(func() { tileFetchTimeout, peerTileTimeout = f, p })
}

// drain reads frames from a fake peer and never answers (an older build ignores PeerTileGet).
func drain(ctx context.Context, c *websocket.Conn) {
	for {
		if _, _, err := readFrame(ctx, c); err != nil {
			return
		}
	}
}

// With one silent and one good peer, the first call stays within the overall deadline and the second call skips the
// silent peer, even though it is the last-answer favourite.
func TestPeerTileSkipsSilentPeer(t *testing.T) {
	shortTileTimes(t, 3*time.Second, 2*time.Second)
	m := newMesh(t, 3, false)
	a := m.nodes[0]
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	silent := dialAsPeer(t, ctx, m, 0, 1)
	good := dialAsPeer(t, ctx, m, 0, 2)
	go drain(ctx, silent)
	go func() {
		for {
			f, _, err := readFrame(ctx, good)
			if err != nil {
				return
			}
			if g := f.GetTileGet(); g != nil {
				writeFrame(ctx, good, tileFrame(g.Req, []byte{0x1a, 5}))
			}
		}
	}()
	for i := 0; i < 2; i++ {
		a.repl.lastTile.set(nil, m.nodes[1].id) // the silent peer would be asked first
		start := time.Now()
		d, err := a.repl.FetchTile(ctx, 4, 2, 3)
		el := time.Since(start)
		if err != nil || !bytes.Equal(d, []byte{0x1a, 5}) {
			t.Fatalf("call %d: %v %v", i, d, err)
		}
		if el > tileFetchTimeout+500*time.Millisecond {
			t.Fatalf("call %d took %s", i, el)
		}
		if i == 1 && el > 500*time.Millisecond {
			t.Fatalf("second call waited on the silent peer: %s", el)
		}
	}
	// the silent mark expires
	a.repl.silentTile.mark(m.nodes[1].id, time.Now().Add(-time.Second))
	if a.repl.silentTile.is(m.nodes[1].id, time.Now()) {
		t.Fatal("expired mark still skips the peer")
	}
}

// With only silent peers, FetchTile returns ErrMissing within the overall deadline; the next call is immediate.
func TestPeerTileOnlySilentPeers(t *testing.T) {
	shortTileTimes(t, 3*time.Second, 2*time.Second)
	m := newMesh(t, 3, false)
	a := m.nodes[0]
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	go drain(ctx, dialAsPeer(t, ctx, m, 0, 1))
	go drain(ctx, dialAsPeer(t, ctx, m, 0, 2))
	start := time.Now()
	if _, err := a.repl.FetchTile(ctx, 4, 2, 3); !errors.Is(err, tiles.ErrMissing) {
		t.Fatal(err)
	}
	if el := time.Since(start); el > tileFetchTimeout+500*time.Millisecond {
		t.Fatalf("missing took %s", el)
	}
	// the peer that used its full per-peer time is skipped now; the other got only the rest of the budget
	if !a.repl.silentTile.is(m.nodes[1].id, time.Now()) && !a.repl.silentTile.is(m.nodes[2].id, time.Now()) {
		t.Fatal("no peer remembered as silent")
	}
	// a cancelled caller gets its own error, not ErrMissing
	cctx, ccancel := context.WithCancel(ctx)
	ccancel()
	if _, err := a.repl.FetchTile(cctx, 4, 2, 3); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// A new session to a peer clears its silent mark: a short outage doesn't keep the peer skipped for tileSilentFor.
func TestPeerTileSilentMarkClearedOnNewSession(t *testing.T) {
	m := newMesh(t, 2, false)
	a := m.nodes[0]
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	a.repl.silentTile.mark(m.nodes[1].id, time.Now().Add(tileSilentFor))
	if !a.repl.silentTile.is(m.nodes[1].id, time.Now()) {
		t.Fatal("mark not set")
	}
	go drain(ctx, dialAsPeer(t, ctx, m, 0, 1))
	deadline := time.Now().Add(10 * time.Second)
	for !a.repl.reg.has(m.nodes[1].id) {
		if time.Now().After(deadline) {
			t.Fatal("session never registered")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// the mark is cleared right after the registration: allow the session goroutine a moment
	for until := time.Now().Add(2 * time.Second); a.repl.silentTile.is(m.nodes[1].id, time.Now()); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatal("the new session did not clear the silent mark")
		}
	}
}
