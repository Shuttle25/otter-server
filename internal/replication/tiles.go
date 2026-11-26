package replication

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	pb "ottermsg/server/internal/proto/otterv1"
	"ottermsg/server/internal/tiles"
)

// TileSource is what a node can answer a peer's PeerTileGet with: its cache, then its own upstream (M11, D141).
// Implementations must never ask other peers.
type TileSource interface {
	Local(ctx context.Context, z, x, y uint32) ([]byte, error)
}

const (
	peerTileTimeout = 10 * time.Second // per peer, asking side; an older build ignores the frame and times out
	tileServeTime   = 12 * time.Second // serving side: cache, then our own upstream
)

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
// piece that passes tiles.Check; the peer is untrusted. No peer has it → tiles.ErrMissing.
func (r *Replicator) FetchTile(ctx context.Context, z, x, y uint32) ([]byte, error) {
	if !tiles.Valid(z, x, y) {
		return nil, tiles.ErrMissing
	}
	sessions := r.reg.all()
	if last := r.lastTile.get(nil); last != nil {
		for i, s := range sessions {
			if string(s.peer) == string(last) {
				sessions[0], sessions[i] = sessions[i], sessions[0]
				break
			}
		}
	}
	for _, s := range sessions {
		pctx, cancel := context.WithTimeout(ctx, peerTileTimeout)
		data, err := s.tile(pctx, z, x, y)
		cancel()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil || data == nil {
			continue
		}
		if err := tiles.Check(data); err != nil {
			r.log.Warn("peer sent a bad map piece", "peer", hex.EncodeToString(s.peer), "bytes", len(data))
			continue
		}
		r.lastTile.set(nil, s.peer)
		return data, nil
	}
	return nil, fmt.Errorf("%w (asked %d peers)", tiles.ErrMissing, len(sessions))
}
