package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"os"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	pb "ottermsg/server/internal/proto/otterv1"
)

func TestHoldsAndDropBackupCopy(t *testing.T) {
	s, _ := open(t)
	ctx := context.Background()
	u := newUser(t, s, "anna")
	blob := u.persistentBlob(t, s, 2*262144)
	if held, _ := s.Holds(ctx, blob); held {
		t.Fatal("held without chunks")
	}
	s.MarkChunk(ctx, blob, 0)
	if held, _ := s.Holds(ctx, blob); held {
		t.Fatal("held with one chunk of two")
	}
	s.MarkChunk(ctx, blob, 1)
	if held, _ := s.Holds(ctx, blob); !held {
		t.Fatal("complete blob not held")
	}
	// a fresh blob nothing references is not a candidate yet (backup.publish follows the upload)
	if items, err := s.LocalBackupItems(ctx, time.Now().Add(-time.Hour).UnixMilli()); err != nil || len(items) != 0 {
		t.Fatalf("fresh unreferenced blob is a candidate: %d %v", len(items), err)
	}
	meta := u.backupMeta(t, s, 1, blob)
	items, err := s.LocalBackupItems(ctx, time.Now().Add(-time.Hour).UnixMilli())
	if err != nil || len(items) != 1 || !bytes.Equal(items[0], blob) {
		t.Fatalf("items %x %v (want only the blob: the meta waits for it)", items, err)
	}
	if held, _ := s.Holds(ctx, meta); !held {
		t.Fatal("backup meta not held")
	}
	if err := s.DropBackupCopy(ctx, blob); err != nil {
		t.Fatal(err)
	}
	items, err = s.LocalBackupItems(ctx, time.Now().Add(-time.Hour).UnixMilli())
	if err != nil || len(items) != 1 || !bytes.Equal(items[0], meta) {
		t.Fatalf("items %x %v (want the meta once its blob is gone)", items, err)
	}
	if err := s.DropBackupCopy(ctx, meta); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Blob(ctx, blob); err != ErrNotFound {
		t.Fatalf("blob row still there after drop: %v", err)
	}
	if have, _ := s.BlobChunks(ctx, blob); len(have) != 0 {
		t.Fatal("chunk rows still there after drop")
	}
	if gone, _ := s.BlobGone(ctx, blob); !gone {
		t.Fatal("no tombstone: a lagging peer could resurrect it")
	}
	if _, err := s.Get(ctx, meta); err != ErrNotFound {
		t.Fatal("backup meta still stored")
	}
	if _, err := s.BackupFor(ctx, "anna"); err != ErrNotFound {
		t.Fatalf("backups row survived: %v", err)
	}
	if items, _ := s.LocalBackupItems(ctx, time.Now().UnixMilli()+1); len(items) != 0 {
		t.Fatalf("dropped items still listed: %d", len(items))
	}
	if held, _ := s.Holds(ctx, r16()); held {
		t.Fatal("unknown key held")
	}
	// re-sent by a lagging peer: stays gone
	u.reapply(t, s, blob)
	if _, err := s.Get(ctx, blob); err != ErrNotFound {
		t.Fatal("dropped blob resurrected")
	}
	if p, _ := s.BlobPersistent(ctx, blob); p {
		t.Fatal("dropped blob still persistent here")
	}
}

// A backup superseded here by a newer one counts as held: the node with no_backups must not keep a stale copy
// forever because the newer backup reached the other nodes first (D50, D113).
func TestHoldsSuperseded(t *testing.T) {
	s, _ := open(t)
	ctx := context.Background()
	u := newUser(t, s, "anna")
	b1 := u.persistentBlob(t, s, 1000)
	m1 := u.backupMeta(t, s, 1, b1)
	b2 := u.persistentBlob(t, s, 1000)
	s.MarkChunk(ctx, b2, 0)
	m2 := u.backupMeta(t, s, 2, b2)
	for _, k := range [][]byte{b1, m1, b2, m2} {
		if held, err := s.Holds(ctx, k); err != nil || !held {
			t.Fatalf("%x: held=%v %v", k, held, err)
		}
	}
	if p, _ := s.BlobPersistent(ctx, b2); !p {
		t.Fatal("persistent blob not reported")
	}
	// an older backup arriving after the newer one is dropped on apply and also counts as held
	b0 := u.persistentBlob(t, s, 1000)
	m0 := u.backupMeta(t, s, 1, b0) // version 1 after version 2: loses
	if held, _ := s.Holds(ctx, m0); !held {
		t.Fatal("losing older backup meta not reported as superseded")
	}
	// expired from the oplog by the janitor: still superseded
	if _, err := s.Expire(ctx, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if held, _ := s.Holds(ctx, m1); !held {
		t.Fatal("superseded meta forgotten after the janitor")
	}
}

// BlobDigest (D167) hashes the nonce, the prover's node id, then every chunk in order, read through open one chunk at a time; a blob not
// held completely here, or not a backup, has no digest.
func TestHandoffBlobDigest(t *testing.T) {
	s, _ := open(t)
	ctx := context.Background()
	u := newUser(t, s, "anna")
	blob := u.persistentBlob(t, s, 262144+1000)
	chunks := map[uint32][]byte{0: bytes.Repeat([]byte{1}, 262144), 1: bytes.Repeat([]byte{2}, 1000)}
	var opened []uint32
	open := func(idx uint32) (io.ReadCloser, error) {
		opened = append(opened, idx)
		c, ok := chunks[idx]
		if !ok {
			return nil, os.ErrNotExist
		}
		return io.NopCloser(bytes.NewReader(c)), nil
	}
	nonce := bytes.Repeat([]byte{7}, 32)
	prover := bytes.Repeat([]byte{6}, 16) // the proving node's id
	s.MarkChunk(ctx, blob, 0)
	if d, err := s.BlobDigest(ctx, blob, nonce, prover, open); err != nil || d != nil {
		t.Fatalf("digest of an incomplete blob: %x %v", d, err)
	}
	s.MarkChunk(ctx, blob, 1)
	d, err := s.BlobDigest(ctx, blob, nonce, prover, open)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	h.Write(nonce)
	h.Write(prover)
	h.Write(chunks[0])
	h.Write(chunks[1])
	if !bytes.Equal(d, h.Sum(nil)) {
		t.Fatalf("digest %x, want SHA-256(nonce ‖ prover ‖ ciphertext) %x", d, h.Sum(nil))
	}
	if len(opened) != 2 || opened[0] != 0 || opened[1] != 1 {
		t.Fatalf("chunks opened %v, want [0 1]", opened)
	}
	other := bytes.Repeat([]byte{8}, 32)
	if d2, _ := s.BlobDigest(ctx, blob, other, prover, open); bytes.Equal(d2, d) {
		t.Fatal("the digest does not depend on the nonce")
	}
	opened = nil
	if d2, _ := s.BlobDigest(ctx, blob, nonce, r16(), open); d2 == nil || bytes.Equal(d2, d) {
		t.Fatal("the digest does not name its prover (D167)")
	}
	delete(chunks, 1) // the row says held, the file is gone
	if d, err := s.BlobDigest(ctx, blob, nonce, prover, open); err != nil || d != nil {
		t.Fatalf("digest with a chunk file missing: %x %v", d, err)
	}
	if d, err := s.BlobDigest(ctx, r16(), nonce, prover, open); err != nil || d != nil {
		t.Fatalf("digest of an unknown key: %x %v", d, err)
	}
}

// NewerBackupMeta (D167): the owner's current BACKUP_META when it names another blob; BackupOfBlob: the backup that
// names this blob here, if any.
func TestHandoffNewerBackupMeta(t *testing.T) {
	s, _ := open(t)
	ctx := context.Background()
	u := newUser(t, s, "anna")
	b1 := u.persistentBlob(t, s, 1000)
	if rec, err := s.NewerBackupMeta(ctx, b1); err != nil || rec != nil {
		t.Fatalf("newer meta without any backup: %v %v", rec, err)
	}
	if ref, err := s.BackupOfBlob(ctx, b1); err != nil || ref != nil {
		t.Fatalf("backup of an unreferenced blob: %+v %v", ref, err)
	}
	m1 := u.backupMeta(t, s, 1, b1)
	if rec, err := s.NewerBackupMeta(ctx, b1); err != nil || rec != nil {
		t.Fatalf("newer meta while b1 is current: %v %v", rec, err)
	}
	ref, err := s.BackupOfBlob(ctx, b1)
	if err != nil || ref == nil || !bytes.Equal(ref.UserID, u.id) || ref.Version != 1 || ref.CreatedMs != t0 {
		t.Fatalf("backup of b1: %+v %v", ref, err)
	}
	b2 := u.persistentBlob(t, s, 1000)
	m2 := u.backupMeta(t, s, 2, b2)
	rec, err := s.NewerBackupMeta(ctx, b1)
	if err != nil || rec == nil {
		t.Fatalf("no newer meta for the superseded b1: %v", err)
	}
	raw, _ := proto.Marshal(rec)
	want, _ := proto.Marshal(u.items[string(m2)].Record)
	if !bytes.Equal(raw, want) {
		t.Fatal("newer meta is not the current BACKUP_META record")
	}
	var body pb.RecordBody
	if err := proto.Unmarshal(rec.Body, &body); err != nil || body.Type != pb.RecordType_BACKUP_META {
		t.Fatalf("newer meta body: %v %v", body.Type, err)
	}
	if rec, _ := s.NewerBackupMeta(ctx, b2); rec != nil {
		t.Fatal("newer meta for the current blob")
	}
	if ref, _ := s.BackupOfBlob(ctx, b1); ref != nil {
		t.Fatal("superseded b1 still referenced")
	}
	_ = m1
}
