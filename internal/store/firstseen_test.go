package store

import (
	"context"
	"testing"
	"time"

	pb "ottermsg/server/internal/proto/otterv1"
)

func TestFirstSeenSetOnceFromNodeClock(t *testing.T) {
	s, _ := open(t)
	u := r16()
	e := entry(u, "anna", 1)
	e.RegisteredMs = 1
	s.now = func() time.Time { return time.UnixMilli(5000) }
	if err := apply(t, s, mkItemAt(t, pb.RecordType_DIRECTORY_ENTRY, u, e, 1)); err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return time.UnixMilli(9000) }
	e2 := entry(u, "anna", 2)
	e2.RegisteredMs = 1
	if err := apply(t, s, mkItemAt(t, pb.RecordType_DIRECTORY_ENTRY, u, e2, 2)); err != nil {
		t.Fatal(err)
	}
	m, err := s.FirstSeen(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := m[string(u)]; !ok || got != 5000 || len(m) != 1 {
		t.Fatalf("first seen %v, want 5000 only", m)
	}
}
