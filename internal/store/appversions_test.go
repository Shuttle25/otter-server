package store

import (
	"context"
	"testing"

	pb "ottermsg/server/internal/proto/otterv1"
)

func TestAppVersionCountsOnly(t *testing.T) {
	s, _ := open(t)
	ctx := context.Background()
	const day = int64(24 * 60 * 60 * 1000)
	now := 100 * day
	a, b, c, d := r16(), r16(), r16(), r16()
	rec := func(u []byte, k pb.ClientKind, v uint32, at int64) {
		t.Helper()
		if err := s.RecordAppVersion(ctx, u, k, v, at); err != nil {
			t.Fatal(err)
		}
	}
	rec(a, pb.ClientKind_PHONE, 23, now-day) // replaced by the next login of the same account
	rec(a, pb.ClientKind_PHONE, 24, now)
	rec(b, pb.ClientKind_PHONE, 24, now-2*day)
	rec(c, pb.ClientKind_PHONE, 24, now-31*day) // older than 30 days: not counted
	rec(d, pb.ClientKind_CLIENT_KIND_UNSPECIFIED, 0, now)   // an old app sends nothing: phone, unknown
	got, err := s.AppVersionCounts(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	want := []AppVersionCount{{pb.ClientKind_PHONE, 24, 2}, {pb.ClientKind_PHONE, 0, 1}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("counts %+v, want %+v", got, want)
	}
	// the janitor drops the old row
	if _, err := s.Expire(ctx, now); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_versions`).Scan(&n); err != nil || n != 3 {
		t.Fatalf("rows after expire: %d %v", n, err)
	}
}
