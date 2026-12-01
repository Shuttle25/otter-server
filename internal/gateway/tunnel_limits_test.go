package gateway

import (
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"ottermsg/server/internal/limits"
	pb "ottermsg/server/internal/proto/otterv1"
)

// relayedFrom serves the gateway as if every new connection came through a restore tunnel from *from (D166).
func relayedFrom(from *atomic.Value) func(http.Handler) http.Handler {
	return func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r2 := r.Clone(r.Context())
			r2.RemoteAddr = from.Load().(string)
			h.ServeHTTP(w, r2)
		})
	}
}

func frozen(ks ...*limits.Keyed) {
	now := time.Now()
	for _, k := range ks {
		k.Now = func() time.Time { return now }
	}
}

// D166: phone A at 20 public calls a minute does not stop phone B through the same relay; the relay as a whole gets
// 80 a minute, and a refused call of a phone does not use up the relay's budget.
func TestTunnelPublicMethodsPerPhone(t *testing.T) {
	var from atomic.Value
	n := startNodeWrapped(t, relayedFrom(&from), func(g *Gateway) { frozen(g.IPRequests, g.IPPublic, g.TunnelRequests, g.TunnelPublic) })
	phone := func(src string) *client { from.Store(src); return dial(t, n) }
	public := func(c *client) bool {
		st, msg := c.call("news.publish", &pb.RecordRequest{}, nil)
		if !tooMany(st, msg) && st != pb.Status_STATUS_INVALID {
			t.Fatalf("news.publish: %v %s", st, msg)
		}
		return !tooMany(st, msg)
	}
	a := phone("tunnel:00/203.0.113.1")
	for i := 0; i < 20; i++ {
		if !public(a) {
			t.Fatalf("phone A call %d refused", i)
		}
	}
	for i := 0; i < 5; i++ {
		if public(a) {
			t.Fatal("phone A past 20 a minute")
		}
	}
	for p := 2; p <= 4; p++ {
		c := phone("tunnel:00/203.0.113." + string(rune('0'+p)))
		for i := 0; i < 20; i++ {
			if !public(c) {
				t.Fatalf("phone %d call %d refused (phone A's refusals used the relay's budget?)", p, i)
			}
		}
	}
	if public(phone("tunnel:00/2001:db8:1:2::/64")) {
		t.Fatal("5th phone past the relay's 80 a minute")
	}
	if public(phone("tunnel:00")) {
		t.Fatal("an old-opener stream of the same relay past its 80 a minute")
	}
	if !public(phone("tunnel:01/203.0.113.1")) {
		t.Fatal("another relay refused")
	}
	if !public(phone("203.0.113.1:5000")) {
		t.Fatal("a direct phone refused")
	}
}

// D166: the request rate (IPRequests) is per phone too, under the relay's 4× cap.
func TestTunnelRequestsPerPhone(t *testing.T) {
	var from atomic.Value
	n := startNodeWrapped(t, relayedFrom(&from), func(g *Gateway) {
		g.IPRequests, g.TunnelRequests = limits.NewKeyed(0.001, 5), limits.NewKeyed(0.004, 20)
	})
	ping := func(c *client) bool { st, msg := c.call("ping", &pb.Empty{}, nil); return !tooMany(st, msg) }
	ok := 0
	for p := 1; p <= 10; p++ {
		from.Store("tunnel:00/198.51.100." + string(rune('0'+p%10)))
		c := dial(t, n)
		for i := 0; i < 5; i++ {
			if ping(c) {
				ok++
			}
		}
	}
	if ok != 20 {
		t.Fatalf("%d requests through one relay, want 20", ok)
	}
	gw := n.svc.Notify.(*Gateway)
	if gw.Rejected.ReqRate.Load() != 30 {
		t.Fatalf("counters %+v", gw.Rejected.Map())
	}
}

// D166: the relay cap follows the configured per-source request rate (requests_per_ip): always 4×, never the default.
func TestTunnelRequestCapFollowsConfiguredRate(t *testing.T) {
	var from atomic.Value
	n := startNodeWrapped(t, relayedFrom(&from), func(g *Gateway) {
		g.SetRequestsPerIP(1) // burst 10 per phone, 40 per relay
		frozen(g.IPRequests, g.TunnelRequests)
	})
	gw := n.svc.Notify.(*Gateway)
	if gw.TunnelRequests.Rate != 4*gw.IPRequests.Rate || gw.TunnelRequests.Burst != 4*gw.IPRequests.Burst ||
		gw.IPRequests.Burst != 10 || gw.TunnelPublic.Rate != 4*gw.IPPublic.Rate || gw.TunnelPublic.Burst != 4*gw.IPPublic.Burst {
		t.Fatalf("buckets: requests %v/%v vs %v/%v, public %v/%v vs %v/%v", gw.IPRequests.Rate, gw.IPRequests.Burst,
			gw.TunnelRequests.Rate, gw.TunnelRequests.Burst, gw.IPPublic.Rate, gw.IPPublic.Burst, gw.TunnelPublic.Rate, gw.TunnelPublic.Burst)
	}
	ok := 0
	for p := 1; p <= 5; p++ {
		from.Store("tunnel:00/198.51.100." + string(rune('0'+p)))
		c := dial(t, n)
		for i := 0; i < 12; i++ {
			if st, msg := c.call("ping", &pb.Empty{}, nil); !tooMany(st, msg) {
				ok++
			}
		}
	}
	if ok != 40 {
		t.Fatalf("%d requests through one relay at 1/s per phone, want 40", ok)
	}
}
