package replication

import (
	"encoding/hex"
	"net"
	"strings"
	"testing"
	"time"
)

// farAddr opens a tunnel from node 0 to node 1 with the given phone source and returns the remote address the
// receiving node's listener reports for it.
func farAddr(t *testing.T, m *mesh, ln net.Listener, source string) string {
	t.Helper()
	got := acceptOne(ln)
	s := m.session(0, 1)
	tn, err := s.openTunnel(source)
	if err != nil {
		t.Fatal(err)
	}
	phone, relay := net.Pipe()
	t.Cleanup(func() { phone.Close() })
	go s.runTunnel(tn, relay, false)
	select {
	case far := <-got:
		t.Cleanup(func() { far.Close() })
		return far.RemoteAddr().String()
	case <-time.After(3 * time.Second):
		t.Fatal("tunnel never reached the listener")
	}
	return ""
}

// D166: each phone relayed through one node gets its own source "tunnel:<node>/<phone source>".
func TestTunnelTwoPhonesIndependent(t *testing.T) {
	m := newMesh(t, 2, false)
	m.markNoBackups(0)
	m.start()
	ln := m.nodes[1].repl.TunnelListener()
	relay := "tunnel:" + hex.EncodeToString(m.nodes[0].id)
	a := farAddr(t, m, ln, "203.0.113.7")
	b := farAddr(t, m, ln, "2001:db8:1:2::/64")
	if a != relay+"/203.0.113.7" || b != relay+"/2001:db8:1:2::/64" {
		t.Fatalf("phone sources %q, %q", a, b)
	}
}

// D166: an older opener sends no source: every phone it relays shares "tunnel:<node>" (today's behaviour).
func TestTunnelOldOpenerSharedSource(t *testing.T) {
	m := newMesh(t, 2, false)
	m.markNoBackups(0)
	m.start()
	ln := m.nodes[1].repl.TunnelListener()
	relay := "tunnel:" + hex.EncodeToString(m.nodes[0].id)
	if got := farAddr(t, m, ln, ""); got != relay {
		t.Fatalf("old opener source %q", got)
	}
	// a hostile opener's invented source string falls back the same way, also over the wire
	if got := farAddr(t, m, ln, "tunnel:00"); got != relay {
		t.Fatalf("hostile source %q", got)
	}
}

// Only what limits.Source yields for a public IPv4 address or an IPv6 /64 is accepted; anything else (another node's
// bucket name, garbage, other prefix lengths, loopback, over-long) falls back to the relay's own bucket.
func TestTunnelHostileSourceFallsBack(t *testing.T) {
	peer := []byte{0xab, 0xcd}
	for src, want := range map[string]string{
		"203.0.113.7":            "tunnel:abcd/203.0.113.7",
		"2001:db8:1:2::/64":      "tunnel:abcd/2001:db8:1:2::/64",
		"":                       "tunnel:abcd",
		"tunnel:00":              "tunnel:abcd",
		"tunnel:abcd":            "tunnel:abcd",
		"00/1.2.3.4":             "tunnel:abcd",
		"1.2.3.4/tunnel:00":      "tunnel:abcd",
		"1.2.3.4/32":             "tunnel:abcd",
		"2001:db8::/48":          "tunnel:abcd",
		"2001:db8:1:2:3::/64":    "tunnel:abcd", // not masked: limits.Source never yields it
		"2001:db8:1:2::1":        "tunnel:abcd", // a bare IPv6 address
		"2001:DB8:1:2::/64":      "tunnel:abcd", // not canonical
		"::ffff:203.0.113.7":     "tunnel:abcd",
		"203.0.113.007":          "tunnel:abcd",
		" 203.0.113.7":           "tunnel:abcd",
		"203.0.113.7:443":        "tunnel:abcd",
		"127.0.0.1":              "tunnel:abcd",
		"::1":                    "tunnel:abcd",
		"local":                  "tunnel:abcd",
		"unknown":                "tunnel:abcd",
		"evil":                   "tunnel:abcd",
		strings.Repeat("1", 300): "tunnel:abcd",
	} {
		if got := tunnelFrom(peer, src); got != want {
			t.Errorf("tunnelFrom(%q) = %q, want %q", src, got, want)
		}
	}
}

// The opener sends limits.Source of the phone's address; a loopback phone (REALITY's inner listener) sends none.
func TestTunnelOpenerSource(t *testing.T) {
	for addr, want := range map[string]string{
		"203.0.113.7:5000":           "203.0.113.7",
		"[2001:db8:1:2:3:4:5:6]:443": "2001:db8:1:2::/64",
		"127.0.0.1:1":                "",
		"[::1]:1":                    "",
		"garbage":                    "",
	} {
		if got := openerSource(addr); got != want {
			t.Errorf("openerSource(%q) = %q, want %q", addr, got, want)
		}
	}
}
