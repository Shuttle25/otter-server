package service

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"ottermsg/server/internal/tiles"
)

// TilesPerMinute: map pieces one account may get per minute (D141).
const TilesPerMinute = 600

// TileFetcher asks peers (replication.Replicator).
type TileFetcher interface {
	FetchTile(ctx context.Context, z, x, y uint32) ([]byte, error)
}

// Tiles is where this node gets map pieces for phones (M11, D141).
type Tiles struct {
	Cache    *tiles.Cache
	Upstream *tiles.Upstream // nil without [tiles] upstream
	Peers    TileFetcher     // used only when Upstream is nil

	// phone requests answered, of them from the cache, fetched from the upstream, fetched from peers
	Served, Hits, FromUpstream, FromPeers atomic.Int64
}

// TilesGet answers a member's tiles.get: cache, then the node's own upstream, or (only without one) its peers.
// Error texts never carry the coordinates: z14 pins a user's area, and errors can reach logs.
func (s *Service) TilesGet(ctx context.Context, user []byte, z, x, y uint32) ([]byte, error) {
	if s.Tiles == nil || s.Tiles.Cache == nil {
		return nil, fmt.Errorf("%w: map pieces", ErrUnavailable)
	}
	if !tiles.Valid(z, x, y) {
		return nil, fmt.Errorf("%w: map piece coordinates", ErrInvalid)
	}
	if !s.tilesMinute.allow(s.Now(), time.Minute, hex.EncodeToString(user), TilesPerMinute) {
		return nil, fmt.Errorf("%w: at most %d map pieces a minute", ErrQuota, TilesPerMinute)
	}
	t := s.Tiles
	if b, ok := t.Cache.Get(z, x, y); ok {
		t.Hits.Add(1)
		t.Served.Add(1)
		return b, nil
	}
	var b []byte
	var err error
	fromUpstream := t.Upstream != nil
	switch {
	case fromUpstream:
		b, err = t.Upstream.Fetch(ctx, z, x, y)
	case t.Peers != nil:
		b, err = t.Peers.FetchTile(ctx, z, x, y)
	default:
		err = tiles.ErrMissing
	}
	// every error is mapped to a status here, so none reaches the gateway's "request failed" log
	if errors.Is(err, tiles.ErrBusy) {
		return nil, fmt.Errorf("%w: map busy", ErrRetryLater)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: map piece", ErrNotFound)
	}
	if err := t.Cache.Put(z, x, y, b); err != nil { // also checks a peer's piece
		return nil, fmt.Errorf("%w: map piece", ErrNotFound)
	}
	if fromUpstream {
		t.FromUpstream.Add(1)
	} else {
		t.FromPeers.Add(1)
	}
	t.Served.Add(1)
	return b, nil
}

// Local answers peers: cache, then own upstream. Never other peers (D141).
func (t *Tiles) Local(ctx context.Context, z, x, y uint32) ([]byte, error) {
	if b, ok := t.Cache.Get(z, x, y); ok {
		return b, nil
	}
	if t.Upstream == nil {
		return nil, tiles.ErrMissing
	}
	// plain sentinels only: Fetch and Put errors can carry the piece's z/x/y path
	b, err := t.Upstream.Fetch(ctx, z, x, y)
	if errors.Is(err, tiles.ErrBusy) {
		return nil, tiles.ErrBusy
	}
	if err != nil || t.Cache.Put(z, x, y, b) != nil {
		return nil, tiles.ErrMissing
	}
	return b, nil
}
