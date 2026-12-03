package service

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	pb "ottermsg/server/internal/proto/otterv1"
)

func decoyMeta(u *user, salt []byte) *pb.BackupMeta {
	v := make([]byte, 32)
	rand.Read(v)
	return &pb.BackupMeta{Salt: salt, KdfMKib: 65536, KdfT: 3, KdfP: 1, AuthVerifier: v,
		BlobKey: append(append([]byte{}, u.id...), make([]byte, 16)...)}
}

// C20: a member without a backup answers backup.auth exactly like one with a backup, on every node.
func TestBackupDecoy(t *testing.T) {
	f1 := newFx(t)
	withBlobs(t, f1)
	ctx := context.Background()
	anna := f1.mustRegister(f1.invite(nil, time.Hour), "anna")
	salt := bytes.Repeat([]byte{7}, 16)
	decoy := sign(t, pb.RecordType_BACKUP_META, anna.id, decoyMeta(anna, salt), anna.priv)
	if err := f1.svc.PublishBackup(ctx, anna.id, decoy); err != nil {
		t.Fatalf("decoy: %v", err)
	}
	a1, err := f1.svc.BackupAuth(ctx, "anna")
	if err != nil || !bytes.Equal(a1.Salt, salt) || a1.KdfMKib != DefaultKdfMKib || a1.KdfT != DefaultKdfT ||
		a1.KdfP != DefaultKdfP { // a P1 decoy answers P2 (D168)
		t.Fatalf("auth: %+v %v", a1, err)
	}

	// a second node that got the entry and the decoy by replication answers the same
	f2 := newFx(t)
	f2.svc.NetworkPub = f1.svc.NetworkPub
	entry, _ := f1.svc.Store.UserByID(ctx, anna.id)
	var entryRec pb.Record
	proto.Unmarshal(entry.EntryRaw, &entryRec)
	if _, err := f2.svc.ApplyReplicated(ctx, peerID, &entryRec); err != nil {
		t.Fatal(err)
	}
	if applied, err := f2.svc.ApplyReplicated(ctx, peerID, decoy); err != nil || !applied {
		t.Fatalf("replicated decoy: %v %v", applied, err)
	}
	if a2, _ := f2.svc.BackupAuth(ctx, "anna"); !proto.Equal(a1, a2) {
		t.Fatalf("node answers differ: %+v %+v", a1, a2)
	}

	// any secret fails like a wrong password and is counted
	if _, _, err := f1.svc.BackupFetch(ctx, "anna", "203.0.113.5", make([]byte, 32)); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("fetch against a decoy: %v", err)
	}
	if n, _ := f1.svc.Store.AuthFailures(ctx, "anna", 0); n != 1 {
		t.Fatalf("failures %d", n)
	}

	// shapes a hostile peer might send
	_, mallory, _ := ed25519.GenerateKey(nil)
	sized, named := decoyMeta(anna, salt), decoyMeta(anna, salt)
	sized.Size = 10
	named.BlobKey[31] = 1
	for name, rec := range map[string]*pb.Record{
		"decoy with a size":    sign(t, pb.RecordType_BACKUP_META, anna.id, sized, anna.priv),
		"decoy naming a blob":  sign(t, pb.RecordType_BACKUP_META, anna.id, named, anna.priv),
		"decoy by another key": sign(t, pb.RecordType_BACKUP_META, anna.id, decoyMeta(anna, salt), mallory),
	} {
		if _, err := f2.svc.ApplyReplicated(ctx, peerID, rec); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v", name, err)
		}
	}

	// a real backup replaces the decoy; a later decoy never replaces a real backup
	realSalt := f1.publishBackup(anna, bytes.Repeat([]byte{1}, 32))
	later := sign(t, pb.RecordType_BACKUP_META, anna.id, decoyMeta(anna, bytes.Repeat([]byte{8}, 16)), anna.priv)
	if err := f1.svc.PublishBackup(ctx, anna.id, later); err != nil {
		t.Fatal(err)
	}
	if a3, _ := f1.svc.BackupAuth(ctx, "anna"); !bytes.Equal(a3.Salt, realSalt) {
		t.Fatalf("decoy replaced the real backup: %x", a3.Salt)
	}
}

// D168, as a hostile prober: after unknown names answer P2, a never-seen name, a member with a P1 decoy (a phone
// before 0.20.0) and a member with a P2 decoy must answer alike — same KDF numbers, same salt length, and every other
// byte of the response identical.
func TestDecoyAnswersLikeUnknownName(t *testing.T) {
	f := newFx(t)
	withBlobs(t, f)
	ctx := context.Background()
	p1 := f.mustRegister(f.invite(nil, time.Hour), "olga")
	p2 := f.mustRegister(f.invite(nil, time.Hour), "petr")
	m1 := decoyMeta(p1, bytes.Repeat([]byte{5}, 16)) // KDF 65536/3/1
	m2 := decoyMeta(p2, bytes.Repeat([]byte{6}, 16))
	m2.KdfMKib, m2.KdfT, m2.KdfP = 131072, 4, 1
	for u, m := range map[*user]*pb.BackupMeta{p1: m1, p2: m2} {
		if err := f.svc.PublishBackup(ctx, u.id, sign(t, pb.RecordType_BACKUP_META, u.id, m, u.priv)); err != nil {
			t.Fatal(err)
		}
	}
	var shapes [][]byte
	for _, name := range []string{"never_seen", "olga", "petr"} {
		a, err := f.svc.BackupAuth(ctx, name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(a.Salt) != 16 || a.KdfMKib != 131072 || a.KdfT != 4 || a.KdfP != 1 {
			t.Fatalf("%s answers %+v", name, a)
		}
		a.Salt = make([]byte, len(a.Salt))
		b, err := proto.MarshalOptions{Deterministic: true}.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		shapes = append(shapes, b)
	}
	if !bytes.Equal(shapes[0], shapes[1]) || !bytes.Equal(shapes[0], shapes[2]) {
		t.Fatalf("responses differ beyond the salt: %x %x %x", shapes[0], shapes[1], shapes[2])
	}
	// the stored P1 decoy is untouched (replication carries it as published)
	if _, m, err := f.svc.currentBackup(ctx, "olga"); err != nil || m.KdfMKib != 65536 || m.KdfT != 3 {
		t.Fatalf("stored decoy rewritten: %+v %v", m, err)
	}
}

// D168: a real backup (version >= 1) made with P1 still answers its own P1 numbers, so a P1 restore keeps working.
func TestRealP1BackupAnswersP1(t *testing.T) {
	f := newFx(t)
	withBlobs(t, f)
	anna := f.mustRegister(f.invite(nil, time.Hour), "anna")
	salt := f.publishBackup(anna, bytes.Repeat([]byte{1}, 32)) // version 1, KDF 65536/3/1
	a, err := f.svc.BackupAuth(context.Background(), "anna")
	if err != nil || !bytes.Equal(a.Salt, salt) || a.KdfMKib != 65536 || a.KdfT != 3 || a.KdfP != 1 {
		t.Fatalf("real P1 backup answers %+v %v", a, err)
	}
}
