package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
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

func TestRegisterFutureCreatedPrekeysRefused(t *testing.T) {
	f := newFx(t)
	now := time.Now()
	f.svc.Now = func() time.Time { return now }
	u, req := f.registerReq(f.invite(nil, time.Hour), "anna")
	var pk pb.PreKeys
	pkBody := &pb.RecordBody{}
	_ = proto.Unmarshal(req.Prekeys.Body, pkBody)
	_ = proto.Unmarshal(pkBody.Payload, &pk)
	req.Prekeys = signAt(t, pb.RecordType_PREKEYS, u, &pk, now.Add(MaxClockSkew+time.Hour).UnixMilli())
	if _, err := f.svc.Register(context.Background(), req); !errors.Is(err, ErrInvalid) {
		t.Fatalf("want ErrInvalid, got %v", err)
	}
}
