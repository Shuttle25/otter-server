package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/protobuf/proto"
	pb "ottermsg/server/internal/proto/otterv1"
	"ottermsg/server/internal/service"
	"ottermsg/server/internal/tiles"
)

func withTiles(t *testing.T, up *tiles.Upstream) func(*Gateway) {
	return func(g *Gateway) {
		c, err := tiles.OpenCache(t.TempDir(), 64<<20)
		if err != nil {
			t.Fatal(err)
		}
		g.svc.Tiles = &service.Tiles{Cache: c, Upstream: up}
	}
}

func TestTilesGet(t *testing.T) {
	var hits atomic.Int32
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.Write([]byte{0x1a, 9}) }))
	defer up.Close()
	var logs syncBuf
	n := startNode(t, withTiles(t, tiles.NewUpstream(up.URL+"/{z}/{x}/{y}", up.Client())), withLogs(&logs))
	_, cs := members(t, n, "anna", "boris")
	ca := cs[0]
	var resp pb.TileResponse
	if st, msg := ca.call("tiles.get", &pb.TileRequest{Z: 3, X: 1, Y: 1}, &resp); st != pb.Status_STATUS_OK || len(resp.Data) != 2 {
		t.Fatal(st, msg)
	}
	resp.Reset()
	if st, msg := cs[1].call("tiles.get", &pb.TileRequest{Z: 3, X: 1, Y: 1}, &resp); st != pb.Status_STATUS_OK || len(resp.Data) != 2 {
		t.Fatal(st, msg)
	}
	if hits.Load() != 1 {
		t.Fatalf("cache missed: %d upstream hits", hits.Load())
	}
	if st, _ := ca.call("tiles.get", &pb.TileRequest{Z: 15}, &resp); st != pb.Status_STATUS_INVALID {
		t.Fatal(st)
	}
	if st, _ := ca.call("tiles.get", &pb.TileRequest{Z: 2, X: 4}, &resp); st != pb.Status_STATUS_INVALID {
		t.Fatal(st)
	}
	anon := dial(t, n)
	if st, _ := anon.call("tiles.get", &pb.TileRequest{Z: 1}, &resp); st != pb.Status_STATUS_UNAUTHORIZED {
		t.Fatal(st)
	}
	if strings.Contains(logs.String(), "tiles.get") {
		t.Fatalf("tile requests logged:\n%s", logs.String())
	}
}

// A revoked member's tiles.get is refused, even when it raced the session close (C2).
func TestTilesGetRevoked(t *testing.T) {
	n := startNode(t, withTiles(t, nil))
	as, cs := members(t, n, "anna", "boris")
	rec := revocation(t, n, as[0].id)
	var body pb.RecordBody
	if err := proto.Unmarshal(rec.Body, &body); err != nil {
		t.Fatal(err)
	}
	if _, _, err := n.svc.Store.ApplyFrom(context.Background(), rec, &body, n.svc.NodeID); err != nil { // no notification
		t.Fatal(err)
	}
	if st, ok := tryCall(cs[0], "tiles.get", &pb.TileRequest{Z: 1}); !ok || st != pb.Status_STATUS_REVOKED {
		t.Fatalf("revoked: %v answered=%v", st, ok)
	}
	waitClosed(t, cs[0])
}

func TestTilesQuota(t *testing.T) {
	n := startNode(t, withTiles(t, nil))
	now := time.Now()
	n.svc.Now = func() time.Time { return now }
	if err := n.svc.Tiles.Cache.Put(2, 1, 1, []byte{0x1a, 1}); err != nil {
		t.Fatal(err)
	}
	_, cs := members(t, n, "anna")
	var resp pb.TileResponse
	for i := range service.TilesPerMinute {
		if st, msg := cs[0].call("tiles.get", &pb.TileRequest{Z: 2, X: 1, Y: 1}, &resp); st != pb.Status_STATUS_OK {
			t.Fatal(i, st, msg)
		}
	}
	if st, _ := cs[0].call("tiles.get", &pb.TileRequest{Z: 2, X: 1, Y: 1}, &resp); st != pb.Status_STATUS_QUOTA {
		t.Fatal(st)
	}
	now = now.Add(time.Minute)
	if st, msg := cs[0].call("tiles.get", &pb.TileRequest{Z: 2, X: 1, Y: 1}, &resp); st != pb.Status_STATUS_OK {
		t.Fatal(st, msg)
	}
}

func TestTilesNoUpstreamNeverDialsIt(t *testing.T) {
	var hits atomic.Int32
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer up.Close()
	n := startNode(t, withTiles(t, nil))
	_, cs := members(t, n, "anna", "boris")
	var resp pb.TileResponse
	if st, _ := cs[0].call("tiles.get", &pb.TileRequest{Z: 2, X: 1, Y: 1}, &resp); st != pb.Status_STATUS_NOT_FOUND {
		t.Fatal(st)
	}
	if hits.Load() != 0 {
		t.Fatal("node without upstream contacted it")
	}
}

func TestTilesOff(t *testing.T) {
	n := startNode(t)
	_, cs := members(t, n, "anna")
	if st, _ := cs[0].call("tiles.get", &pb.TileRequest{Z: 1}, &pb.TileResponse{}); st != pb.Status_STATUS_UNAVAILABLE {
		t.Fatal(st)
	}
}

// tiles.get may wait on the upstream or peers: it runs off the read loop, so the session stays responsive (pings,
// messages, call signalling) while map pieces load.
func TestTilesGetDoesNotBlockSession(t *testing.T) {
	release := make(chan struct{})
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.Write([]byte{0x1a, 9})
	}))
	defer up.Close()
	defer close(release)
	n := startNode(t, withTiles(t, tiles.NewUpstream(up.URL+"/{z}/{x}/{y}", up.Client())))
	_, cs := members(t, n, "anna")
	c := cs[0]
	b, _ := proto.Marshal(&pb.TileRequest{Z: 3, X: 1, Y: 1})
	f, _ := proto.Marshal(&pb.Frame{Kind: &pb.Frame_Request{Request: &pb.Request{Id: 1000, Method: "tiles.get", Body: b}}})
	if err := c.c.Write(context.Background(), websocket.MessageBinary, f); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // the upstream request is in flight
	start := time.Now()
	if st, ok := tryCall(c, "ping", &pb.Empty{}); !ok || st != pb.Status_STATUS_OK {
		t.Fatalf("ping while a map piece loads: %v answered=%v", st, ok)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("ping took %v", d)
	}
}

// With the session's 4 tile slots busy, another tiles.get is answered RETRY_LATER at once instead of stalling the
// read loop (a map view asks for many pieces together).
func TestTilesGetSlotsFull(t *testing.T) {
	release := make(chan struct{})
	var started atomic.Int32
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started.Add(1)
		<-release
		w.Write([]byte{0x1a, 9})
	}))
	defer up.Close()
	defer close(release)
	n := startNode(t, withTiles(t, tiles.NewUpstream(up.URL+"/{z}/{x}/{y}", up.Client())))
	_, cs := members(t, n, "anna")
	c := cs[0]
	for i := range uint32(4) { // four different pieces, all waiting on the upstream
		b, _ := proto.Marshal(&pb.TileRequest{Z: 3, X: i, Y: 1})
		f, _ := proto.Marshal(&pb.Frame{Kind: &pb.Frame_Request{Request: &pb.Request{Id: 1000 + uint64(i), Method: "tiles.get", Body: b}}})
		if err := c.c.Write(context.Background(), websocket.MessageBinary, f); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; started.Load() < 4; i++ {
		if i > 250 {
			t.Fatalf("upstream requests started: %d", started.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
	start := time.Now()
	if st, ok := tryCall(c, "tiles.get", &pb.TileRequest{Z: 3, X: 5, Y: 1}); !ok || st != pb.Status_STATUS_RETRY_LATER {
		t.Fatalf("5th tiles.get: %v answered=%v", st, ok)
	}
	if st, ok := tryCall(c, "ping", &pb.Empty{}); !ok || st != pb.Status_STATUS_OK {
		t.Fatalf("ping: %v answered=%v", st, ok)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("took %v", d)
	}
	if started.Load() != 4 {
		t.Fatalf("5th piece reached the upstream: %d", started.Load())
	}
}
