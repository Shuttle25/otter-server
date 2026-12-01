package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"io"
	"os"

	"google.golang.org/protobuf/proto"
	pb "ottermsg/server/internal/proto/otterv1"
)

// Holds answers PeerHoldsQuery (D113): the record is stored here and, for a BLOB_META, every chunk too. A backup
// record this node received and later deleted as superseded (a newer backup replaced it, D50) also counts: the
// asking node must not keep a stale copy because the newer one got here first.
func (s *Store) Holds(ctx context.Context, key []byte) (bool, error) {
	var typ int32
	var chunks sql.NullInt64
	var have int64
	err := s.r.QueryRowContext(ctx, `SELECT r.type, b.chunks, (SELECT COUNT(*) FROM blob_chunks c WHERE c.blob_key=r.record_key)
		FROM records r LEFT JOIN blobs b ON b.blob_key=r.record_key WHERE r.record_key=?`, key).Scan(&typ, &chunks, &have)
	if err == nil {
		if pb.RecordType(typ) == pb.RecordType_BLOB_META {
			return chunks.Valid && have == chunks.Int64, nil
		}
		return true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	var x int
	err = s.r.QueryRowContext(ctx, `SELECT 1 FROM compacted WHERE record_key=?
		UNION ALL SELECT 1 FROM blob_tombstones WHERE blob_key=? LIMIT 1`, key, key).Scan(&x)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// LocalBackupItems lists the backup records stored here, persistent blobs first, for a node with no_backups to hand
// off (D113). A blob qualifies once a BACKUP_META references it or it was created before olderThanMs: the phone's
// backup.publish right after the upload must still find it here. A BACKUP_META qualifies once its blob is gone from
// here (dropping it first would make the blob wait for olderThanMs again).
func (s *Store) LocalBackupItems(ctx context.Context, olderThanMs int64) ([][]byte, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT b.blob_key FROM blobs b WHERE b.persistent=1 AND
		  (EXISTS (SELECT 1 FROM backups k WHERE k.blob_key=b.blob_key) OR b.created_ms < ?)
		UNION ALL SELECT r.record_key FROM records r LEFT JOIN backups k ON k.record_key=r.record_key
		  WHERE r.type=? AND (k.blob_key IS NULL OR NOT EXISTS (SELECT 1 FROM blobs b WHERE b.blob_key=k.blob_key))`,
		olderThanMs, int32(pb.RecordType_BACKUP_META))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var k []byte
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// DropBackupCopy deletes this node's copy of a handed-off backup record or blob (D113). A blob is tombstoned like a
// superseded backup (chunk files go with the next sweep); a BACKUP_META leaves its row in backups.
func (s *Store) DropBackupCopy(ctx context.Context, key []byte) error {
	return s.write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var typ int32
		err := tx.QueryRowContext(ctx, `SELECT type FROM records WHERE record_key=?`, key).Scan(&typ)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		switch pb.RecordType(typ) {
		case pb.RecordType_BLOB_META:
			return gcBlob(ctx, tx, key, true, s.now().UnixMilli())
		case pb.RecordType_BACKUP_META:
			if _, err := tx.ExecContext(ctx, `DELETE FROM backups WHERE record_key=?`, key); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `DELETE FROM records WHERE record_key=?`, key)
			return err
		}
		return nil
	})
}

// BlobPersistent: key is a backup blob stored here.
func (s *Store) BlobPersistent(ctx context.Context, key []byte) (bool, error) {
	var p bool
	err := s.r.QueryRowContext(ctx, `SELECT persistent FROM blobs WHERE blob_key=?`, key).Scan(&p)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return p, err
}

// BlobDigest answers PeerProveQuery (D167): SHA-256(nonce ‖ prover ‖ ciphertext) of a backup blob held here
// completely, prover being the raw 16-byte node id of the node that proves (so an answer relayed from another holder
// never matches), the chunks streamed in order through open (one chunk file open at a time, never the whole blob in memory). nil when the
// blob is not a persistent blob held completely here, or a chunk file is missing.
func (s *Store) BlobDigest(ctx context.Context, key, nonce, prover []byte, open func(idx uint32) (io.ReadCloser, error)) ([]byte, error) {
	var chunks, have int64
	err := s.r.QueryRowContext(ctx, `SELECT b.chunks, (SELECT COUNT(*) FROM blob_chunks c WHERE c.blob_key=b.blob_key)
		FROM blobs b WHERE b.blob_key=? AND b.persistent=1`, key).Scan(&chunks, &have)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if chunks <= 0 || have != chunks {
		return nil, nil
	}
	h := sha256.New()
	h.Write(nonce)
	h.Write(prover)
	for i := int64(0); i < chunks; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f, err := open(uint32(i))
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		_, err = io.Copy(h, f)
		f.Close()
		if err != nil {
			return nil, err
		}
	}
	return h.Sum(nil), nil
}

// NewerBackupMeta answers PeerProveQuery for a blob not held here (D167): the blob owner's current BACKUP_META when
// it names another blob, nil otherwise. The asking node verifies it (signature, author, version); this side only
// finds it. The owner is the key's first 16 bytes (blob key = owner ‖ id, D45).
func (s *Store) NewerBackupMeta(ctx context.Context, key []byte) (*pb.Record, error) {
	if len(key) != 32 {
		return nil, nil
	}
	var raw []byte
	err := s.r.QueryRowContext(ctx, `SELECT r.raw FROM backups k JOIN records r ON r.record_key=k.record_key
		WHERE k.user_id=? AND k.blob_key<>?`, key[:16], key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rec := &pb.Record{}
	if err := proto.Unmarshal(raw, rec); err != nil {
		return nil, err
	}
	return rec, nil
}

// BackupRef: the current backup of a user that names a given blob.
type BackupRef struct {
	UserID             []byte
	Version, CreatedMs int64
}

// BackupOfBlob returns the current backup naming this blob here, or nil (D167: what a supersession must beat).
func (s *Store) BackupOfBlob(ctx context.Context, key []byte) (*BackupRef, error) {
	b := &BackupRef{}
	err := s.r.QueryRowContext(ctx, `SELECT user_id, version, created_ms FROM backups WHERE blob_key=?`, key).
		Scan(&b.UserID, &b.Version, &b.CreatedMs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return b, nil
}
