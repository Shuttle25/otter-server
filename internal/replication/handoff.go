package replication

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"time"

	"ottermsg/server/internal/blobs"
	pb "ottermsg/server/internal/proto/otterv1"
	"ottermsg/server/internal/service"
)

var (
	handoffEvery  = time.Minute
	handoffMinAge = time.Hour // an unreferenced backup blob waits this long: backup.publish follows the upload
	// handoffProofTimeout: how long a PeerProveQuery waits (D167), the PeerHoldsQuery wait; an older peer never
	// answers. The peer reads the whole blob first: 10 s covers MaxBlobSize (100 MiB) at 10 MB/s.
	handoffProofTimeout = peerChunkTimeout
	// proveHook, when set (tests only), runs before a proof reads the blob.
	proveHook func()
)

func holdsFrame(req uint64, held bool) *pb.PeerFrame {
	return &pb.PeerFrame{Kind: &pb.PeerFrame_Holds{Holds: &pb.PeerHolds{Req: req, Held: held}}}
}

// holds asks this peer whether it holds key (D113); an older peer never answers and ctx ends.
func (s *session) holds(ctx context.Context, key []byte) (bool, error) {
	id := s.reqID.Add(1)
	ch := make(chan bool, 1)
	s.pmu.Lock()
	s.hpending[id] = ch
	s.pmu.Unlock()
	defer func() { s.pmu.Lock(); delete(s.hpending, id); s.pmu.Unlock() }()
	s.send(&pb.PeerFrame{Kind: &pb.PeerFrame_HoldsQuery{HoldsQuery: &pb.PeerHoldsQuery{Req: id, RecordKey: key}}})
	select {
	case h := <-ch:
		return h, nil
	case <-ctx.Done():
		return false, ctx.Err()
	case <-s.ctx.Done():
		return false, s.ctx.Err()
	}
}

func proveFrame(req uint64, digest []byte, superseded *pb.Record) *pb.PeerFrame {
	return &pb.PeerFrame{Kind: &pb.PeerFrame_Prove{Prove: &pb.PeerProve{Req: req, Digest: digest, SupersededBy: superseded}}}
}

// serveProve answers a PeerProveQuery (D167). One proof runs at a time per session: a query while one runs is
// answered "not held" at once (the asker keeps its copy and asks again next round). A malformed query gets the same.
func (s *session) serveProve(q *pb.PeerProveQuery) {
	if len(q.Nonce) != service.ProveNonceLen || len(q.RecordKey) != blobs.KeyLen || !s.proving.CompareAndSwap(false, true) {
		s.send(proveFrame(q.Req, nil, nil))
		return
	}
	go func() {
		defer s.proving.Store(false)
		defer func() {
			if p := recover(); p != nil { // one bad request must never stop the node (D83)
				s.r.log.Error("answering a proof panicked", "peer", fmt.Sprintf("%x", s.peer), "panic", p)
				s.send(proveFrame(q.Req, nil, nil))
			}
		}()
		if h := proveHook; h != nil {
			h()
		}
		d, sup, err := s.r.svc.Prove(s.ctx, q.RecordKey, q.Nonce)
		if err != nil {
			s.r.log.Warn("proof of storage", "key", hex.EncodeToString(q.RecordKey), "err", err)
			d, sup = nil, nil
		}
		s.send(proveFrame(q.Req, d, sup))
	}()
}

// prove asks this peer for a proof of storage of key with nonce (D167); an older peer never answers and ctx ends.
func (s *session) prove(ctx context.Context, key, nonce []byte) (*pb.PeerProve, error) {
	id := s.reqID.Add(1)
	ch := make(chan *pb.PeerProve, 1)
	s.pmu.Lock()
	s.ppending[id] = ch
	s.pmu.Unlock()
	defer func() { s.pmu.Lock(); delete(s.ppending, id); s.pmu.Unlock() }()
	s.send(&pb.PeerFrame{Kind: &pb.PeerFrame_ProveQuery{ProveQuery: &pb.PeerProveQuery{Req: id, RecordKey: key, Nonce: nonce}}})
	select {
	case p := <-ch:
		return p, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}

// proved: this peer proves it holds the backup blob key, or shows the newer signed BACKUP_META that replaced it
// (D167). A fresh nonce per query; the expected digest comes from our own copy, read only when the peer answers with
// a digest. An empty or wrong digest never matches; the comparison is constant-time.
func (r *Replicator) proved(ctx context.Context, s *session, key []byte) (bool, string) {
	nonce := make([]byte, service.ProveNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return false, "nonce: " + err.Error()
	}
	pctx, cancel := context.WithTimeout(ctx, handoffProofTimeout)
	p, err := s.prove(pctx, key, nonce)
	cancel()
	switch {
	case err != nil:
		return false, "no answer: " + err.Error()
	case len(p.Digest) > 0:
		// the id of the peer we asked, authenticated by the session handshake: a peer that relays another
		// holder's answer returns a digest naming that holder, which never matches (D167)
		want, err := r.svc.BlobDigest(ctx, key, nonce, s.peer)
		if err != nil || len(want) == 0 {
			return false, fmt.Sprintf("own copy unreadable: %v", err)
		}
		if len(p.Digest) != len(want) || subtle.ConstantTimeCompare(p.Digest, want) != 1 {
			return false, "wrong digest"
		}
		return true, ""
	case p.SupersededBy != nil:
		if r.svc.VerifySupersession(ctx, key, p.SupersededBy) {
			return true, ""
		}
		return false, "supersession does not verify"
	}
	return false, "not held"
}

// HandoffWaiting: backup blobs the last handoff round kept because a peer said "held" but did not prove it (D167).
func (r *Replicator) HandoffWaiting() int { return int(r.hwaiting.Load()) }

// confirmationsNeeded: distinct nodes without no_backups that must hold a backup before a node with no_backups
// drops its copy: min(2, their number) (D113, owner Q3).
func confirmationsNeeded(m *pb.Manifest) int {
	n := 0
	for _, x := range m.GetNodes() {
		if !x.NoBackups {
			n++
		}
	}
	return min(2, n)
}

// RunBackupHandoff: on a node marked no_backups, deletes the backups phones uploaded here once enough other nodes
// hold them (D113). The queries ride on the existing peer sessions, whichever side dialed (D132).
func (r *Replicator) RunBackupHandoff(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(handoffEvery):
		}
		r.handoffOnce(ctx)
	}
}

func (r *Replicator) handoffOnce(ctx context.Context) {
	m := r.svc.CurrentManifest()
	if m == nil || !service.NodeNoBackups(m, r.svc.NodeID) {
		return
	}
	need := confirmationsNeeded(m)
	if need == 0 {
		return // no node may keep backups: keep ours rather than lose them
	}
	keys, err := r.st.LocalBackupItems(ctx, time.Now().Add(-handoffMinAge).UnixMilli())
	if err != nil {
		r.log.Warn("backup handoff", "err", err)
		return
	}
	waiting := 0
	for _, k := range keys {
		// D167: a blob needs a proof of storage from each confirming peer; a BACKUP_META keeps PeerHolds alone
		blob, err := r.st.BlobPersistent(ctx, k)
		if err != nil {
			r.log.Warn("backup handoff", "key", hex.EncodeToString(k), "err", err)
			continue
		}
		got, unproved := 0, false
		for _, s := range r.reg.all() {
			if service.NodeNoBackups(m, s.peer) {
				continue
			}
			qctx, cancel := context.WithTimeout(ctx, peerChunkTimeout)
			held, err := s.holds(qctx, k)
			cancel()
			if err != nil || !held {
				continue
			}
			if blob {
				if ok, why := r.proved(ctx, s, k); !ok { // proofs run one at a time: one full read of our copy each
					if ctx.Err() != nil {
						return
					}
					unproved = true
					r.log.Warn("handoff: proof failed", "key", hex.EncodeToString(k), "peer", r.labelOf(s.peer), "reason", why)
					continue
				}
			}
			got++
			if got >= need {
				break
			}
		}
		if ctx.Err() != nil {
			return
		}
		if got < need {
			if unproved {
				waiting++
			}
			continue
		}
		if err := r.svc.DropBackupCopy(ctx, k); err != nil {
			r.log.Warn("backup handoff drop", "key", hex.EncodeToString(k), "err", err)
		} else {
			r.log.Info("backup handed off", "key", hex.EncodeToString(k), "confirmations", got)
		}
	}
	r.hwaiting.Store(int64(waiting))
}
