package service

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// D166: phone A exhausting its restore attempts through a tunnel does not slow phone B through the same tunnel.
func TestTunnelTwoPhonesIndependentRestore(t *testing.T) {
	f := newFx(t)
	ctx := context.Background()
	now := time.Now()
	f.svc.Now = func() time.Time { return now }
	a, b := "tunnel:aa/203.0.113.1", "tunnel:aa/2001:db8:1:2::/64"
	for i := 0; i < RestoreLimits.FreePerSource; i++ {
		if _, _, err := f.svc.BackupFetch(ctx, fmt.Sprintf("ghost%d", i), a, make([]byte, 32)); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("phone A failure %d: %v", i, err)
		}
	}
	if _, _, err := f.svc.BackupFetch(ctx, "next", a, make([]byte, 32)); !errors.Is(err, ErrRetryLater) {
		t.Fatalf("phone A past its allowance: %v", err)
	}
	if _, _, err := f.svc.BackupFetch(ctx, "next", b, make([]byte, 32)); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("phone B slowed by phone A: %v", err)
	}
}

// D166: a hostile relay inventing 100 phone sources gets 4× one source's free attempts in all, then slows down;
// another relay and direct phones keep their own budgets.
func TestTunnelInventedSourcesCapped(t *testing.T) {
	f := newFx(t)
	ctx := context.Background()
	now := time.Now()
	f.svc.Now = func() time.Time { return now }
	free, later := 0, 0
	for i := 0; i < 100; i++ {
		src := fmt.Sprintf("tunnel:aa/198.51.%d.%d", i/250, i%250+1)
		for j := 0; j < 3; j++ {
			_, _, err := f.svc.BackupFetch(ctx, fmt.Sprintf("ghost-%d-%d", i, j), src, make([]byte, 32))
			switch {
			case errors.Is(err, ErrUnauthorized):
				if later > 0 {
					t.Fatalf("free failure after a slow-down (source %d)", i)
				}
				free++
			case errors.Is(err, ErrRetryLater):
				later++
			default:
				t.Fatalf("source %d: %v", i, err)
			}
		}
	}
	if want := 4 * RestoreLimits.FreePerSource; free != want || RestoreLimitsOverall.FreePerSource != want {
		t.Fatalf("free failures through one relay: %d, want %d", free, want)
	}
	if later != 300-free {
		t.Fatalf("refused %d", later)
	}
	// an old-opener stream of the same relay shares the overall cap
	if _, _, err := f.svc.BackupFetch(ctx, "ghost-old", "tunnel:aa", make([]byte, 32)); !errors.Is(err, ErrRetryLater) {
		t.Fatalf("old opener past the overall cap: %v", err)
	}
	if _, _, err := f.svc.BackupFetch(ctx, "ghost-x", "tunnel:ab/198.51.0.1", make([]byte, 32)); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("another relay slowed: %v", err)
	}
	if _, _, err := f.svc.BackupFetch(ctx, "ghost-y", "198.51.0.1", make([]byte, 32)); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("a direct phone slowed: %v", err)
	}
	// the overall cap backs off like a source: BaseDelay after the last failure, one more attempt, then twice that
	now = now.Add(RestoreLimitsOverall.BaseDelay)
	if _, _, err := f.svc.BackupFetch(ctx, "ghost-z", "tunnel:aa/203.0.113.200", make([]byte, 32)); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("after the backoff: %v", err)
	}
	now = now.Add(RestoreLimitsOverall.BaseDelay)
	if _, _, err := f.svc.BackupFetch(ctx, "ghost-z2", "tunnel:aa/203.0.113.201", make([]byte, 32)); !errors.Is(err, ErrRetryLater) {
		t.Fatalf("backoff did not double: %v", err)
	}
}

// D166: a relay that sends no phone source (older node) keeps today's single "tunnel:<node>" source.
func TestTunnelOldOpenerSharedSourceRestore(t *testing.T) {
	f := newFx(t)
	ctx := context.Background()
	now := time.Now()
	f.svc.Now = func() time.Time { return now }
	for i := 0; i < RestoreLimits.FreePerSource; i++ {
		if _, _, err := f.svc.BackupFetch(ctx, fmt.Sprintf("ghost%d", i), "tunnel:aa", make([]byte, 32)); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("failure %d: %v", i, err)
		}
	}
	if _, _, err := f.svc.BackupFetch(ctx, "next", "tunnel:aa", make([]byte, 32)); !errors.Is(err, ErrRetryLater) {
		t.Fatalf("old opener past one source's allowance: %v", err)
	}
	// its failures also count towards the relay's overall cap: 90 more through invented sources, then slowed
	for i := 0; i < 3*RestoreLimits.FreePerSource; i++ {
		src := fmt.Sprintf("tunnel:aa/198.51.100.%d", i/2+1)
		if _, _, err := f.svc.BackupFetch(ctx, fmt.Sprintf("p%d", i), src, make([]byte, 32)); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("phone failure %d: %v", i, err)
		}
	}
	if _, _, err := f.svc.BackupFetch(ctx, "next", "tunnel:aa/198.51.100.200", make([]byte, 32)); !errors.Is(err, ErrRetryLater) {
		t.Fatalf("relay past its overall cap: %v", err)
	}
}
