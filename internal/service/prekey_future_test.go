package service

import (
	"context"
	"errors"
	"testing"
	"time"

	pb "ottermsg/server/internal/proto/otterv1"
)

// Pins C8: a PREKEYS submit dated beyond the allowed clock skew is refused (it would outrank every later record).
func TestPrekeysFutureCreatedRefusedOnSubmit(t *testing.T) {
	f := newFx(t)
	anna := f.mustRegister(f.invite(nil, time.Hour), "anna")
	now := time.Now()
	f.svc.Now = func() time.Time { return now }
	pk := &pb.PreKeys{DeviceId: 1, RegistrationId: 5}
	rec := signAt(t, pb.RecordType_PREKEYS, anna, pk, now.Add(MaxClockSkew+time.Second).UnixMilli())
	if _, err := f.svc.Submit(context.Background(), anna.id, rec, pb.RecordType_PREKEYS); !errors.Is(err, ErrInvalid) {
		t.Fatalf("want ErrInvalid, got %v", err)
	}
}
