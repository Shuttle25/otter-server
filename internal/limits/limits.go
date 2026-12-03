// Package limits: token buckets per key and per-IP connection limits (D116).
package limits

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type bucket struct {
	tokens float64
	last   time.Time
}

// Keyed holds one token bucket per key (an IP, a user id). nil or key "" allows everything.
type Keyed struct {
	Rate, Burst float64 // tokens per second, bucket size
	Now         func() time.Time
	mu          sync.Mutex
	m           map[string]*bucket
	swept       time.Time
}

func NewKeyed(perSec, burst float64) *Keyed {
	return &Keyed{Rate: perSec, Burst: burst, m: map[string]*bucket{}}
}

// Allow takes one token from key's bucket; false = over the rate.
func (k *Keyed) Allow(key string) bool {
	if k == nil || key == "" {
		return true
	}
	now := time.Now()
	if k.Now != nil {
		now = k.Now()
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.m == nil {
		k.m = map[string]*bucket{}
	}
	if now.Sub(k.swept) > time.Minute { // idle buckets are full again: forget them
		for key, b := range k.m {
			if now.Sub(b.last) > 10*time.Minute {
				delete(k.m, key)
			}
		}
		k.swept = now
	}
	b := k.m[key]
	if b == nil {
		b = &bucket{tokens: k.Burst, last: now}
		k.m[key] = b
	} else {
		b.tokens = min(k.Burst, b.tokens+now.Sub(b.last).Seconds()*k.Rate)
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Refund returns one token taken by Allow (the request was refused by a later check), never above Burst.
func (k *Keyed) Refund(key string) {
	if k == nil || key == "" {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if b := k.m[key]; b != nil {
		b.tokens = min(k.Burst, b.tokens+1)
	}
}

// Ready reports, without taking a token or creating a bucket, whether key's bucket has a token now.
func (k *Keyed) Ready(key string) bool {
	if k == nil || key == "" {
		return true
	}
	now := time.Now()
	if k.Now != nil {
		now = k.Now()
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	b := k.m[key]
	return b == nil || min(k.Burst, b.tokens+now.Sub(b.last).Seconds()*k.Rate) >= 1
}

// AllowBoth takes a token from per[key] and then from all[overall] (skipped when overall is ""). A request refused
// by its own bucket takes nothing from the overall one, and one refused by the overall bucket gets its own token back,
// so neither a flooding phone nor a busy relay uses up the other's budget (D166). While the overall bucket is empty
// the per-key bucket is not touched at all, so a relay inventing sources adds no buckets.
func AllowBoth(per *Keyed, key string, all *Keyed, overall string) bool {
	if overall != "" && !all.Ready(overall) {
		return false
	}
	if !per.Allow(key) {
		return false
	}
	if overall != "" && !all.Allow(overall) {
		per.Refund(key)
		return false
	}
	return true
}

// Counters count refusals per kind (otter_rejected_total{kind}, see Map for the kind names).
type Counters struct {
	ConnIP, ConnRate, ReqRate, PublicRate, UserRate, Pending, Disk atomic.Int64
}

// Map returns the counters by kind name, as monitoring exports them.
func (c *Counters) Map() map[string]int64 {
	return map[string]int64{"conn_ip": c.ConnIP.Load(), "conn_rate": c.ConnRate.Load(), "req_rate": c.ReqRate.Load(),
		"public_rate": c.PublicRate.Load(), "user_rate": c.UserRate.Load(), "pending": c.Pending.Load(), "disk": c.Disk.Load()}
}

// Source is the limit key of a remote address: the IPv4 address, the IPv6 /64 (one phone or home network, as the
// restore limit D105), a loopback address unchanged, a relayed restore stream's "tunnel:<node id>/<phone source>"
// (or "tunnel:<node id>" from an older relay, D105) unchanged, "" if unparsable. No forwarding header is ever trusted.
func Source(remoteAddr string) string {
	if strings.HasPrefix(remoteAddr, "tunnel:") {
		return remoteAddr
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	switch {
	case ip == nil:
		return ""
	case ip.IsLoopback():
		return ip.String()
	case ip.To4() != nil:
		return ip.To4().String()
	}
	m := net.CIDRMask(64, 128)
	return (&net.IPNet{IP: ip.Mask(m), Mask: m}).String()
}

// maxPhoneSource bounds a relayed phone source: the longest IPv6 /64 Source yields is 4·5−1+5 = 24 bytes.
const maxPhoneSource = 48

// PhoneSource reports whether s is exactly what Source yields for a non-loopback IPv4 address or an IPv6 /64: the
// only phone sources a node accepts from a relay in PeerTunnelOpen.source (D166). Anything else — another relay's
// "tunnel:" key, other prefix lengths, unmasked or non-canonical text, loopback, over-long input — is refused.
func PhoneSource(s string) bool {
	if s == "" || len(s) > maxPhoneSource || strings.HasPrefix(s, "tunnel:") {
		return false
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		ip, n, err := net.ParseCIDR(s)
		if err != nil || ip.To4() != nil || ip.IsLoopback() {
			return false
		}
		ones, bits := n.Mask.Size()
		return ones == 64 && bits == 128 && Source("["+s[:i]+"]:0") == s
	}
	ip := net.ParseIP(s)
	return ip != nil && !ip.IsLoopback() && ip.To4() != nil && ip.To4().String() == s && Source(s) == s
}

// TunnelPrefix is how a relayed connection's key starts; TunnelKey builds it: "tunnel:<hex node id>/<phone source>"
// when phone passes PhoneSource, else "tunnel:<hex node id>" (an older relay, or a source we refuse, D166).
const TunnelPrefix = "tunnel:"

func TunnelKey(nodeHex, phone string) string {
	if PhoneSource(phone) {
		return TunnelPrefix + nodeHex + "/" + phone
	}
	return TunnelPrefix + nodeHex
}

// Overall is the relay-wide key of a relayed connection's key ("tunnel:<node>/<phone>" or "tunnel:<node>" →
// "tunnel:<node>"), checked at 4× the per-source numbers on top of the per-phone key (D166); "" for any other key.
func Overall(src string) string {
	if !strings.HasPrefix(src, TunnelPrefix) {
		return ""
	}
	if i := strings.IndexByte(src, '/'); i >= 0 {
		return src[:i]
	}
	return src
}

// ClientIP is the request's limit key (Source of its remote address).
func ClientIP(r *http.Request) string { return Source(r.RemoteAddr) }

// IsLoopback reports whether a key from Source is a loopback address.
func IsLoopback(ip string) bool { p := net.ParseIP(ip); return p != nil && p.IsLoopback() }

// Conns limits concurrent and new requests (each WebSocket is one long request) per source IP.
type Conns struct {
	PerIP          int
	Rate           *Keyed
	Count          *Counters
	ExemptLoopback bool // REALITY's inner listener forwards from 127.0.0.1
	mu             sync.Mutex
	open           map[string]int
}

func (c *Conns) Wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := ClientIP(r)
		if ip == "" || (c.ExemptLoopback && IsLoopback(ip)) {
			h.ServeHTTP(w, r)
			return
		}
		if !c.Rate.Allow(ip) {
			c.Count.ConnRate.Add(1)
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		c.mu.Lock()
		if c.open == nil {
			c.open = map[string]int{}
		}
		if c.open[ip] >= c.PerIP {
			c.mu.Unlock()
			c.Count.ConnIP.Add(1)
			http.Error(w, "too many connections", http.StatusTooManyRequests)
			return
		}
		c.open[ip]++
		c.mu.Unlock()
		defer func() {
			c.mu.Lock()
			if c.open[ip]--; c.open[ip] <= 0 {
				delete(c.open, ip)
			}
			c.mu.Unlock()
		}()
		h.ServeHTTP(w, r)
	})
}
