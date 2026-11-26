package replication

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	pb "ottermsg/server/internal/proto/otterv1"
	"ottermsg/server/internal/tiles"
)

// TileSource is what a node can answer a peer's PeerTileGet with: its cache, then its own upstream (M11, D141).
// Implementations must never ask other peers.
type TileSource interface {
	Local(ctx context.Context, z, x, y uint32) ([]byte, error)
}

// Variables only so tests can shorten them.
var (
	tileFetchTimeout = 12 * time.Second // whole FetchTile, all peers: the phone gives up at 15 s
	peerTileTimeout  = 10 * time.Second // per peer, asking side; an older build ignores the frame and times out
	tileServeTime    = 8 * time.Second  // serving side: cache, then our own upstream; below the asker's peerTileTimeout
	tileSilentFor    = 10 * time.Minute // a peer that timed out on a piece is not asked again for this long
)

// silentPeers remembers peers that let a piece request time out (an older build never answers PeerTileGet), so
// steady state doesn't wait on them for every piece.
type silentPeers struct {
	mu sync.Mutex
	m  map[string]time.Time // peer → until
}

func (p *silentPeers) is(peer []byte, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	until, ok := p.m[string(peer)]
	if ok && !now.Before(until) {
		delete(p.m, string(peer))
		return false
	}
	return ok
}

func (p *silentPeers) mark(peer []byte, until time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[string]time.Time{}
	}
	p.m[string(peer)] = until
}

func (p *silentPeers) clear(peer []byte) { p.mu.Lock(); delete(p.m, string(peer)); p.mu.Unlock() }

func tileFrame(req uint64, data []byte) *pb.PeerFrame {
	return &pb.PeerFrame{Kind: &pb.PeerFrame_Tile{Tile: &pb.PeerTile{Req: req, Data: data, Missing: data == nil}}}
}

// tile asks this peer for one map piece; nil data with no error means the peer doesn't have it.
func (s *session) tile(ctx context.Context, z, x, y uint32) ([]byte, error) {
	id := s.reqID.Add(1)
	ch := make(chan *pb.PeerTile, 1)
	s.pmu.Lock()
	s.tpending[id] = ch
	s.pmu.Unlock()
	defer func() { s.pmu.Lock(); delete(s.tpending, id); s.pmu.Unlock() }()
	s.send(&pb.PeerFrame{Kind: &pb.PeerFrame_TileGet{TileGet: &pb.PeerTileGet{Req: id, Z: z, X: x, Y: y}}})
	select {
	case t := <-ch:
		if t.Missing {
			return nil, nil
		}
		return t.Data, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}

// serveTile answers a peer's PeerTileGet from r.Tiles (cache, then our own upstream), never from other peers, so a
// request cannot loop through the mesh (D141). Coordinates are never logged.
func (s *session) serveTile(g *pb.PeerTileGet) {
	select {
	case s.serveSem <- struct{}{}:
	default: // busy: "missing" at once rather than queue behind replication work
		s.send(tileFrame(g.Req, nil))
		return
	}
	go func() {
		defer func() { <-s.serveSem }()
		defer func() {
			// one bad request must never stop the node (D83); the panic value may carry coordinates: never logged
			if recover() != nil {
				s.r.log.Error("serving a map piece panicked", "peer", hex.EncodeToString(s.peer))
				s.send(tileFrame(g.Req, nil))
			}
		}()
		src := s.r.Tiles
		if src == nil || !tiles.Valid(g.Z, g.X, g.Y) {
			s.send(tileFrame(g.Req, nil))
			return
		}
		ctx, cancel := context.WithTimeout(s.ctx, tileServeTime)
		data, err := src.Local(ctx, g.Z, g.X, g.Y)
		cancel()
		if err != nil || tiles.Check(data) != nil {
			data = nil
		}
		s.send(tileFrame(g.Req, data))
	}()
}

// FetchTile asks live peer sessions one by one (the peer that last answered a piece first) and returns the first
// piece that passes tiles.Check; the peer is untrusted. The whole call takes at most tileFetchTimeout; peers that
// recently let a request time out are skipped. No peer has it in time → tiles.ErrMissing; ctx cancelled → ctx.Err().
func (r *Replicator) FetchTile(ctx context.Context, z, x, y uint32) ([]byte, error) {
	if !tiles.Valid(z, x, y) {
		return nil, tiles.ErrMissing
	}
	all := r.reg.all()
	sessions := all[:0:0]
	now := time.Now()
	for _, s := range all {
		if !r.silentTile.is(s.peer, now) {
			sessions = append(sessions, s)
		}
	}
	if last := r.lastTile.get(nil); last != nil {
		for i, s := range sessions {
			if string(s.peer) == string(last) {
				sessions[0], sessions[i] = sessions[i], sessions[0]
				break
			}
		}
	}
	fctx, fcancel := context.WithTimeout(ctx, tileFetchTimeout)
	defer fcancel()
	asked := 0
	for _, s := range sessions {
		if fctx.Err() != nil {
			break
		}
		asked++
		pctx, cancel := context.WithTimeout(fctx, peerTileTimeout)
		data, err := s.tile(pctx, z, x, y)
		cancel()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			// only a full per-peer timeout marks the peer; running out of the overall budget is not its fault
			if errors.Is(err, context.DeadlineExceeded) && fctx.Err() == nil {
				r.silentTile.mark(s.peer, time.Now().Add(tileSilentFor))
				r.log.Info("peer didn't answer a map piece in time, skipping it for a while",
					"peer", hex.EncodeToString(s.peer), "for", tileSilentFor)
			}
			continue
		}
		r.silentTile.clear(s.peer)
		if data == nil {
			continue
		}
		if err := tiles.Check(data); err != nil {
			r.log.Warn("peer sent a bad map piece", "peer", hex.EncodeToString(s.peer), "bytes", len(data))
			continue
		}
		r.lastTile.set(nil, s.peer)
		return data, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, fmt.Errorf("%w (asked %d of %d peers)", tiles.ErrMissing, asked, len(all))
}
