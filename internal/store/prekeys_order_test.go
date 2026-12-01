package store

import (
	"bytes"
	"time"

	"google.golang.org/protobuf/proto"
	"testing"

	"ottermsg/server/internal/keys"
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

func TestPrekeysFarFutureReplicatedKeepsSigned(t *testing.T) {
	s, _ := open(t)
	u := r16()
	s.now = func() time.Time { return time.UnixMilli(1_000_000) }
	if err := apply(t, s, mkItemAt(t, pb.RecordType_PREKEYS, u, prekeyRec(2, 12), 1_000_000)); err != nil {
		t.Fatal(err)
	}
	far := mkItemAt(t, pb.RecordType_PREKEYS, u, prekeyRec(9, 19, 88), 1_000_000+MaxReplicatedPrekeyAhead.Milliseconds()+1)
	replicate(t, s, far)
	if id, _ := prekeyID(t, s, u, PrekeySigned); id != 2 {
		t.Fatalf("signed id %d, want 2", id)
	}
	if id, _ := prekeyID(t, s, u, PrekeyKyber); id != 12 {
		t.Fatalf("kyber id %d, want 12", id)
	}
	if id, n := prekeyID(t, s, u, PrekeyOneTime); n != 1 || id != 88 {
		t.Fatalf("one-time %d (n=%d), want 88", id, n)
	}
	var n int
	s.r.QueryRow(`SELECT COUNT(*) FROM records WHERE record_key=?`, itemKey(t, far)).Scan(&n)
	if n != 1 {
		t.Fatal("far-future record must still be stored")
	}
}

func itemKey(t *testing.T, it Item) []byte {
	k, err := keys.RecordKey(it.Body.Author, it.Body.Id)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestPrekeysTieLargerRecordKeyWins(t *testing.T) {
	u := r16()
	a := mkItemAt(t, pb.RecordType_PREKEYS, u, prekeyRec(1, 11), 1000)
	b := mkItemAt(t, pb.RecordType_PREKEYS, u, prekeyRec(2, 12), 1000)
	if bytes.Compare(itemKey(t, a), itemKey(t, b)) > 0 {
		a, b = b, a // b has the larger key
	}
	var want uint32
	var pk pb.PreKeys
	proto.Unmarshal(b.Body.Payload, &pk)
	want = pk.SignedPrekey.Id
	for _, order := range [][]Item{{a, b}, {b, a}} {
		s2, _ := open(t)
		for _, it := range order {
			if err := apply(t, s2, it); err != nil {
				t.Fatal(err)
			}
		}
		if id, _ := prekeyID(t, s2, u, PrekeySigned); id != want {
			t.Fatalf("signed id %d, want %d (larger record key)", id, want)
		}
	}
}

func TestPrekeysLegacyRowReplacedByAnyRecord(t *testing.T) {
	s, _ := open(t)
	u := r16()
	if _, err := s.w.Exec(`INSERT INTO prekeys(user_id,device_id,key_id,kind,public,signature) VALUES(?,1,5,?,x'00',x'00')`, u, PrekeySigned); err != nil {
		t.Fatal(err)
	}
	if err := apply(t, s, mkItemAt(t, pb.RecordType_PREKEYS, u, prekeyRec(2, 12), 1)); err != nil {
		t.Fatal(err)
	}
	if id, n := prekeyID(t, s, u, PrekeySigned); n != 1 || id != 2 {
		t.Fatalf("signed id %d (n=%d), want 2", id, n)
	}
}
