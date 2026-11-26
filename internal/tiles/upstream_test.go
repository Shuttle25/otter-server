package tiles

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestUpstreamTileJSONAndOneFetchPerPiece(t *testing.T) {
	var hits atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/planet":
			fmt.Fprintf(w, `{"tiles":["%s/v1/{z}/{x}/{y}.pbf"]}`, srv.URL)
		case r.URL.Path == "/v1/5/3/4.pbf":
			hits.Add(1)
			time.Sleep(50 * time.Millisecond)
			w.Write([]byte{0x1a, 1, 2})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	u := NewUpstream(srv.URL+"/planet", srv.Client())
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if b, err := u.Fetch(context.Background(), 5, 3, 4); err != nil || len(b) != 3 {
				t.Error(b, err)
			}
		}()
	}
	wg.Wait()
	if hits.Load() != 1 {
		t.Fatalf("upstream hit %d times", hits.Load())
	}
	if _, err := u.Fetch(context.Background(), 5, 0, 0); !errors.Is(err, ErrMissing) {
		t.Fatalf("missing: %v", err)
	}
}

func TestUpstreamRefusesHugePiece(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(make([]byte, MaxPiece+10))
	}))
	defer srv.Close()
	u := NewUpstream(srv.URL+"/{z}/{x}/{y}", srv.Client())
	if _, err := u.Fetch(context.Background(), 1, 0, 0); !errors.Is(err, ErrBadPiece) {
		t.Fatalf("got %v", err)
	}
}

func TestUpstreamRateLimit(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte{0x1a})
	}))
	defer srv.Close()
	u := NewUpstream(srv.URL+"/{z}/{x}/{y}", srv.Client())
	now := time.Unix(1_000_000, 0)
	u.now = func() time.Time { return now } // frozen clock: no refill during the loop
	busy := 0
	for i := uint32(0); i < 40; i++ {
		if _, err := u.Fetch(context.Background(), 14, i, 0); errors.Is(err, ErrBusy) {
			busy++
		}
	}
	if busy != 20 || hits.Load() != 20 {
		t.Fatalf("busy %d, upstream hits %d; want 20 and 20", busy, hits.Load())
	}
	now = now.Add(time.Second) // a second later the bucket is full again
	if _, err := u.Fetch(context.Background(), 14, 100, 0); err != nil {
		t.Fatalf("after refill: %v", err)
	}
}

func TestUpstreamStatuses(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/1/0/0":
			w.WriteHeader(http.StatusNoContent)
		case "/1/0/1":
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte{0x1a})
		case "/1/1/0":
			w.Write([]byte{0x1f, 0x8b, 0, 0}) // broken gzip
		case "/1/1/1":
			w.WriteHeader(http.StatusOK) // empty body
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	u := NewUpstream(srv.URL+"/{z}/{x}/{y}", srv.Client())
	ctx := context.Background()
	if _, err := u.Fetch(ctx, 1, 0, 0); !errors.Is(err, ErrMissing) {
		t.Errorf("204: %v", err)
	}
	if _, err := u.Fetch(ctx, 1, 0, 1); err == nil || errors.Is(err, ErrMissing) {
		t.Errorf("500: %v", err)
	}
	if _, err := u.Fetch(ctx, 1, 1, 0); !errors.Is(err, ErrBadPiece) {
		t.Errorf("bad gzip: %v", err)
	}
	if _, err := u.Fetch(ctx, 1, 1, 1); !errors.Is(err, ErrBadPiece) {
		t.Errorf("empty: %v", err)
	}
	if _, err := u.Fetch(ctx, 15, 0, 0); !errors.Is(err, ErrBadCoord) {
		t.Errorf("z 15: %v", err)
	}
	if _, err := u.Fetch(ctx, 2, 4, 0); !errors.Is(err, ErrBadCoord) {
		t.Errorf("x out of range: %v", err)
	}
}

func TestUpstreamTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	hc := srv.Client()
	hc.Timeout = 100 * time.Millisecond
	u := NewUpstream(srv.URL+"/{z}/{x}/{y}", hc)
	start := time.Now()
	if _, err := u.Fetch(context.Background(), 1, 0, 0); err == nil || errors.Is(err, ErrMissing) {
		t.Fatalf("timeout: %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("timeout not applied")
	}
	if NewHTTPClient().Timeout != 15*time.Second {
		t.Fatalf("production timeout %v", NewHTTPClient().Timeout)
	}
}

func TestUpstreamTemplateUsedDirectly(t *testing.T) {
	var paths []string
	var mu sync.Mutex
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path+"?"+r.URL.RawQuery)
		mu.Unlock()
		w.Write([]byte{0x1a, 7})
	}))
	defer srv.Close()
	u := NewUpstream(srv.URL+"/t/{z}/{x}/{y}.pbf?v=2", srv.Client())
	if b, err := u.Fetch(context.Background(), 14, 9000, 5000); err != nil || !bytes.Equal(b, []byte{0x1a, 7}) {
		t.Fatal(b, err)
	}
	if len(paths) != 1 || paths[0] != "/t/14/9000/5000.pbf?v=2" {
		t.Fatalf("requests %q", paths)
	}
}

// tileJSONServer serves /planet whose tiles[0] points at /v<version>/…; only the current version has pieces.
func tileJSONServer(t *testing.T, version *atomic.Int32, resolves *atomic.Int32) *httptest.Server {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/planet" {
			resolves.Add(1)
			fmt.Fprintf(w, `{"tilejson":"3.0.0","tiles":["%s/v%d/{z}/{x}/{y}.pbf"]}`, srv.URL, version.Load())
			return
		}
		if strings.HasPrefix(r.URL.Path, fmt.Sprintf("/v%d/", version.Load())) {
			w.Write([]byte{0x1a})
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestUpstreamReResolvesAfterADay(t *testing.T) {
	var version, resolves atomic.Int32
	version.Store(1)
	srv := tileJSONServer(t, &version, &resolves)
	u := NewUpstream(srv.URL+"/planet", srv.Client())
	now := time.Unix(1_000_000, 0)
	u.now = func() time.Time { return now }
	ctx := context.Background()
	if _, err := u.Fetch(ctx, 1, 0, 0); err != nil {
		t.Fatal(err)
	}
	now = now.Add(23 * time.Hour)
	if _, err := u.Fetch(ctx, 1, 0, 1); err != nil || resolves.Load() != 1 {
		t.Fatalf("within a day: %v, resolves %d", err, resolves.Load())
	}
	version.Store(2)
	now = now.Add(2 * time.Hour)
	if _, err := u.Fetch(ctx, 1, 1, 0); err != nil || resolves.Load() != 2 {
		t.Fatalf("after a day: %v, resolves %d", err, resolves.Load())
	}
}

func TestUpstreamReResolvesAfter404Burst(t *testing.T) {
	var version, resolves atomic.Int32
	version.Store(1)
	srv := tileJSONServer(t, &version, &resolves)
	u := NewUpstream(srv.URL+"/planet", srv.Client())
	ctx := context.Background()
	if _, err := u.Fetch(ctx, 1, 0, 0); err != nil {
		t.Fatal(err)
	}
	version.Store(2) // the old template now answers 404 for everything
	for i := uint32(0); i < missBurst; i++ {
		if _, err := u.Fetch(ctx, 14, i, 0); !errors.Is(err, ErrMissing) {
			t.Fatalf("miss %d: %v", i, err)
		}
	}
	if _, err := u.Fetch(ctx, 14, 0, 1); err != nil || resolves.Load() != 2 {
		t.Fatalf("after burst: %v, resolves %d", err, resolves.Load())
	}
}

func TestUpstreamTileJSONMustPointAtHTTPS(t *testing.T) {
	for _, body := range []string{
		`{"tiles":["http://tiles.example.org/{z}/{x}/{y}.pbf"]}`,
		`{"tiles":[]}`,
		`{"tiles":["https://tiles.example.org/static.pbf"]}`,
		`not json`,
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, body)
		}))
		u := NewUpstream(srv.URL+"/planet", srv.Client())
		_, err := u.Fetch(context.Background(), 1, 0, 0)
		srv.Close()
		if err == nil || errors.Is(err, ErrMissing) {
			t.Errorf("%s: %v", body, err)
		}
	}
}

func TestUpstreamRefusesPlainHTTP(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte{0x1a})
	}))
	defer srv.Close()
	u := NewUpstream(srv.URL+"/{z}/{x}/{y}", srv.Client())
	if _, err := u.Fetch(context.Background(), 1, 0, 0); err == nil || hits.Load() != 0 {
		t.Fatalf("plain http: %v, hits %d", err, hits.Load())
	}
}

func TestUpstreamNoRedirectToPlainHTTP(t *testing.T) {
	var hits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte{0x1a})
	}))
	defer plain.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusFound)
	}))
	defer srv.Close()
	u := NewUpstream(srv.URL+"/{z}/{x}/{y}", srv.Client())
	if _, err := u.Fetch(context.Background(), 1, 0, 0); err == nil || hits.Load() != 0 {
		t.Fatalf("redirect to http: %v, hits %d", err, hits.Load())
	}
}

func TestUpstreamWaiterContextCancel(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.Write([]byte{0x1a})
	}))
	defer srv.Close()
	u := NewUpstream(srv.URL+"/{z}/{x}/{y}", srv.Client())
	leader := make(chan error, 1)
	go func() { _, err := u.Fetch(context.Background(), 3, 1, 1); leader <- err }()
	time.Sleep(50 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := u.Fetch(ctx, 3, 1, 1); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiter: %v", err)
	}
	close(release)
	if err := <-leader; err != nil {
		t.Fatalf("leader: %v", err)
	}
}

// Error texts get logged; z14 coordinates pin a user's area, so neither they nor the piece URL may appear.
func TestUpstreamErrorsHideCoordinates(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("mode") {
		case "slow":
			select {
			case <-release:
			case <-r.Context().Done():
			}
		case "redirect":
			http.Redirect(w, r, "http://127.0.0.1:1"+r.URL.Path, http.StatusFound)
		default:
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer srv.Close()
	defer close(release)
	hc := srv.Client()
	hc.Timeout = 100 * time.Millisecond
	leaks := func(name string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
		for _, s := range []string{"/14/", "9000", "5000", "/p/", "mode="} {
			if strings.Contains(err.Error(), s) {
				t.Errorf("%s: error %q contains %q", name, err, s)
			}
		}
	}
	ctx := context.Background()
	_, err := NewUpstream(srv.URL+"/p/{z}/{x}/{y}.pbf?mode=status", hc).Fetch(ctx, 14, 9000, 5000)
	leaks("status", err)
	_, err = NewUpstream(srv.URL+"/p/{z}/{x}/{y}.pbf?mode=slow", hc).Fetch(ctx, 14, 9000, 5000)
	leaks("timeout", err)
	_, err = NewUpstream(srv.URL+"/p/{z}/{x}/{y}.pbf?mode=redirect", hc).Fetch(ctx, 14, 9000, 5000)
	leaks("redirect", err)
	_, err = NewUpstream(srv.URL+"/p/{z}/{x}/{y}.pbf", hc).Fetch(ctx, 15, 9000, 5000)
	leaks("bad coord", err)

	dead := httptest.NewTLSServer(http.NotFoundHandler())
	deadURL, deadClient := dead.URL, dead.Client()
	dead.Close()
	_, err = NewUpstream(deadURL+"/p/{z}/{x}/{y}.pbf", deadClient).Fetch(ctx, 14, 9000, 5000)
	leaks("network", err)

	// a ctx deadline stays recognisable after the URL is stripped
	slow := NewUpstream(srv.URL+"/p/{z}/{x}/{y}.pbf?mode=slow", srv.Client())
	dctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if _, err := slow.Fetch(dctx, 14, 9000, 5000); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("deadline: %v", err)
	}
	if _, err := slow.Fetch(dctx, 14, 9001, 5000); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("done ctx: %v", err)
	}
}

func TestUpstreamStripURLKeepsDeadline(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()
	u := NewUpstream(srv.URL+"/{z}/{x}/{y}", srv.Client())
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	// the shared fetch has its own 15 s budget; check the leader's error through fetch directly
	_, err := u.fetch(ctx, key{14, 1, 1})
	if !errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "/14/") {
		t.Fatalf("got %v", err)
	}
}

func TestUpstreamDoneContextTakesNoToken(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte{0x1a})
	}))
	defer srv.Close()
	u := NewUpstream(srv.URL+"/{z}/{x}/{y}", srv.Client())
	now := time.Unix(1_000_000, 0)
	u.now = func() time.Time { return now }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := uint32(0); i < 40; i++ {
		if _, err := u.Fetch(ctx, 14, i, 0); !errors.Is(err, context.Canceled) {
			t.Fatalf("done ctx: %v", err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("hits %d", hits.Load())
	}
	if _, err := u.Fetch(context.Background(), 14, 0, 0); err != nil {
		t.Fatalf("bucket drained by cancelled calls: %v", err)
	}
}

func TestUpstreamCapsFetchesInFlight(t *testing.T) {
	release := make(chan struct{})
	var started atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started.Add(1)
		<-release
		w.Write([]byte{0x1a})
	}))
	defer srv.Close()
	u := NewUpstream(srv.URL+"/{z}/{x}/{y}", srv.Client())
	now := time.Unix(1_000_000, 0)
	u.now = func() time.Time { return now }
	u.bucket = tokenBucket{tokens: 1000, last: now} // rate is not what is tested here
	var wg sync.WaitGroup
	for i := uint32(0); i < maxInFlight; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := u.Fetch(context.Background(), 14, i, 0); err != nil {
				t.Error(err)
			}
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		u.mu.Lock()
		n := len(u.flight)
		u.mu.Unlock()
		if n == maxInFlight {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d in flight", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := u.Fetch(context.Background(), 14, 999, 0); !errors.Is(err, ErrBusy) {
		t.Fatalf("over cap: %v", err)
	}
	// joining a piece already in flight is still allowed
	joined := make(chan error, 1)
	go func() { _, err := u.Fetch(context.Background(), 14, 0, 0); joined <- err }()
	for {
		u.mu.Lock()
		n := u.flight[key{14, 0, 0}].callers
		u.mu.Unlock()
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("joiner never attached")
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	wg.Wait()
	if err := <-joined; err != nil {
		t.Fatalf("join: %v", err)
	}
	if started.Load() != maxInFlight {
		t.Fatalf("upstream requests %d", started.Load())
	}
}
