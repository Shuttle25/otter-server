package store

import (
	"testing"

	pb "ottermsg/server/internal/proto/otterv1"
)

func prekeyRec(signedID, kyberID uint32, oneTime ...uint32) *pb.PreKeys {
	p := &pb.PreKeys{DeviceId: 1, RegistrationId: 5,
		SignedPrekey: &pb.SignedPreKey{Id: signedID, PublicKey: make([]byte, 33), Signature: make([]byte, 64)},
		KyberPrekey:  &pb.SignedPreKey{Id: kyberID, PublicKey: make([]byte, 1569), Signature: make([]byte, 64)}}
	for _, id := range oneTime {
		p.OneTime = append(p.OneTime, &pb.OneTimePreKey{Id: id, PublicKey: make([]byte, 33), OwnerNode: []byte("node-node-node-1")})
	}
	return p
}

func prekeyID(t *testing.T, s *Store, u []byte, kind int) (id uint32, n int) {
	t.Helper()
	if err := s.r.QueryRow(`SELECT COUNT(*) FROM prekeys WHERE user_id=? AND kind=?`, u, kind).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n > 0 {
		if err := s.r.QueryRow(`SELECT key_id FROM prekeys WHERE user_id=? AND kind=?`, u, kind).Scan(&id); err != nil {
			t.Fatal(err)
		}
	}
	return
}

func TestPrekeysOlderRecordDoesNotReplaceSigned(t *testing.T) {
	s, _ := open(t)
	u := r16()
	if err := apply(t, s, mkItemAt(t, pb.RecordType_PREKEYS, u, prekeyRec(2, 12), 2000)); err != nil {
		t.Fatal(err)
	}
	if err := apply(t, s, mkItemAt(t, pb.RecordType_PREKEYS, u, prekeyRec(1, 11, 77), 1000)); err != nil {
		t.Fatal(err)
	}
	if id, n := prekeyID(t, s, u, PrekeySigned); n != 1 || id != 2 {
		t.Fatalf("signed id %d (n=%d), want 2", id, n)
	}
	if id, n := prekeyID(t, s, u, PrekeyKyber); n != 1 || id != 12 {
		t.Fatalf("kyber id %d (n=%d), want 12", id, n)
	}
	if id, n := prekeyID(t, s, u, PrekeyOneTime); n != 1 || id != 77 {
		t.Fatalf("one-time %d (n=%d), want 77", id, n)
	}
}

func TestPrekeysNewerReplaces(t *testing.T) {
	s, _ := open(t)
	u := r16()
	if err := apply(t, s, mkItemAt(t, pb.RecordType_PREKEYS, u, prekeyRec(1, 11), 1000)); err != nil {
		t.Fatal(err)
	}
	if err := apply(t, s, mkItemAt(t, pb.RecordType_PREKEYS, u, prekeyRec(2, 12), 2000)); err != nil {
		t.Fatal(err)
	}
	if id, _ := prekeyID(t, s, u, PrekeySigned); id != 2 {
		t.Fatalf("signed id %d, want 2", id)
	}
	if id, _ := prekeyID(t, s, u, PrekeyKyber); id != 12 {
		t.Fatalf("kyber id %d, want 12", id)
	}
}
