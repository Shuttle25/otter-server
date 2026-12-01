package service

import (
	"bytes"
	"context"
	"io"

	"google.golang.org/protobuf/proto"
	pb "ottermsg/server/internal/proto/otterv1"
)

// NodeNoBackups reports whether node id is marked no_backups in the manifest m (D113).
func NodeNoBackups(m *pb.Manifest, id []byte) bool {
	for _, n := range m.GetNodes() {
		if bytes.Equal(n.NodeId, id) {
			return n.NoBackups
		}
	}
	return false
}

// NoBackups: this node is marked no_backups in the current manifest (D113): it never keeps backups at rest.
func (s *Service) NoBackups() bool { return NodeNoBackups(s.CurrentManifest(), s.NodeID) }

// IsBackupRecord: BACKUP_META or a persistent BLOB_META.
func IsBackupRecord(b *pb.RecordBody) bool {
	switch b.Type {
	case pb.RecordType_BACKUP_META:
		return true
	case pb.RecordType_BLOB_META:
		var m pb.BlobMeta
		return proto.Unmarshal(b.Payload, &m) == nil && m.Persistent
	}
	return false
}

// Holds answers PeerHoldsQuery; a node with no_backups never vouches for anyone.
func (s *Service) Holds(ctx context.Context, key []byte) (bool, error) {
	if s.NoBackups() {
		return false, nil
	}
	return s.Store.Holds(ctx, key)
}

// DropBackupCopy deletes a handed-off backup record or blob; its chunk files go with the next sweep.
func (s *Service) DropBackupCopy(ctx context.Context, key []byte) error {
	if err := s.Store.DropBackupCopy(ctx, key); err != nil {
		return err
	}
	s.kickSweep()
	return nil
}

// ProveNonceLen: the PeerProveQuery nonce is exactly this long (D167).
const ProveNonceLen = 32

// Prove answers PeerProveQuery (D167): SHA-256(nonce ‖ this node's id ‖ ciphertext) of a backup blob held here, else the newer signed
// BACKUP_META that replaced it, else neither (not held). A node with no_backups never vouches, as in Holds. One full
// read of the blob, chunk by chunk; the caller limits how many run at once.
func (s *Service) Prove(ctx context.Context, key, nonce []byte) ([]byte, *pb.Record, error) {
	if len(nonce) != ProveNonceLen || len(key) != 32 || s.NoBackups() {
		return nil, nil, nil
	}
	d, err := s.BlobDigest(ctx, key, nonce, s.NodeID) // always our own id: a relayed answer names its real prover
	if err != nil || d != nil {
		return d, nil, err
	}
	rec, err := s.Store.NewerBackupMeta(ctx, key)
	return nil, rec, err
}

// BlobDigest: SHA-256(nonce ‖ prover ‖ ciphertext) of a backup blob held here completely, streamed from the chunk
// files; nil when not held (D167). prover: the raw 16-byte node id of the node that proves.
func (s *Service) BlobDigest(ctx context.Context, key, nonce, prover []byte) ([]byte, error) {
	if s.Blobs == nil {
		return nil, nil
	}
	return s.Store.BlobDigest(ctx, key, nonce, prover, func(idx uint32) (io.ReadCloser, error) { return s.Blobs.Open(key, idx) })
}

// VerifySupersession checks a PeerProve.superseded_by for the backup blob key held here (D167): a valid record
// (signature and payload, the same checks as any record from a peer) of type BACKUP_META, by the blob's owner, naming
// another blob, and newer than the backup that names this blob here: a higher version, or the same version with a
// later created_ms. A blob no backup names here is never superseded this way (it needs a digest proof).
func (s *Service) VerifySupersession(ctx context.Context, key []byte, rec *pb.Record) bool {
	if rec == nil {
		return false
	}
	ref, err := s.Store.BackupOfBlob(ctx, key)
	if err != nil || ref == nil {
		return false
	}
	body, err := s.validator(nil).Validate(rec)
	if err != nil || body.Type != pb.RecordType_BACKUP_META || !bytes.Equal(body.Author, ref.UserID) {
		return false
	}
	if len(key) != 32 || !bytes.Equal(key[:16], ref.UserID) {
		return false
	}
	var m pb.BackupMeta
	if err := proto.Unmarshal(body.Payload, &m); err != nil || bytes.Equal(m.BlobKey, key) {
		return false
	}
	return int64(m.Version) > ref.Version || (int64(m.Version) == ref.Version && body.CreatedMs > ref.CreatedMs)
}
