package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ottermsg/server/internal/metrics"
	pb "ottermsg/server/internal/proto/otterv1"
	"ottermsg/server/internal/store"
)

func TestStatusLineApps(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "n.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	now := time.UnixMilli(1_800_000_000_000)
	var ids [][]byte
	add := func(k pb.ClientKind, v uint32) {
		u := make([]byte, 16)
		rand.Read(u)
		ids = append(ids, u)
		if err := st.RecordAppVersion(ctx, u, k, v, now.UnixMilli()); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		add(pb.ClientKind_PHONE, 24)
	}
	add(pb.ClientKind_PHONE, 23)
	add(pb.ClientKind_CLIENT_KIND_UNSPECIFIED, 0)
	add(pb.ClientKind_DESKTOP, 2)
	s := metrics.Snapshot{Version: "dev", AtMs: now.UnixMilli(), Apps: appCounts(ctx, st, slog.Default(), now)}
	if got, want := s.AppsLine(), "phone:24×3,23×1,?×1;desktop:2×1"; got != want {
		t.Fatalf("apps %q, want %q", got, want)
	}
	if !strings.HasSuffix(s.Line(), " apps=phone:24×3,23×1,?×1;desktop:2×1") {
		t.Fatalf("line %q", s.Line())
	}
	js, _ := json.Marshal(s)
	var prom bytes.Buffer
	s.Prometheus(&prom)
	for _, want := range []string{`"apps":[{"client":"phone","version":24,"count":3}`, `otter_app_versions{client="phone",version="24"} 3`,
		`otter_app_versions{client="desktop",version="2"} 1`} {
		if !strings.Contains(string(js)+prom.String(), want) {
			t.Fatalf("missing %q:\n%s\n%s", want, js, prom.String())
		}
	}
	for _, out := range []string{s.Line(), string(js), prom.String()} {
		for _, id := range ids {
			if strings.Contains(strings.ToLower(out), hex.EncodeToString(id)) {
				t.Fatalf("user id in output: %s", out)
			}
		}
	}
}
