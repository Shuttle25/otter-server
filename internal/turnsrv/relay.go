package turnsrv

import (
	"errors"
	"log/slog"
	"math"
	"net"
	"sync"
	"time"

	"github.com/pion/turn/v5"
)

var (
	errNoTCPRelay  = errors.New("TCP relays are not offered")
	errOnlyIPv4    = errors.New("relays are IPv4 only")
	errPortOutside = errors.New("requested relay port outside the relay range")
)

// relayGen hands out UDP relay sockets from the configured port range, each wrapped with the rate cap and the
// own-port filter. TCP relays (RFC 6062) are refused: WebRTC never asks for them.
type relayGen struct {
	base        *turn.RelayAddressGeneratorPortRange
	own         []net.IP // the relay IP and every local interface address
	minPort     int
	maxPort     int
	bytesPerSec int
	stats       *Stats
	now         func() time.Time
	log         *slog.Logger // "turn allocation closed" lines; nil = none
}

func (g *relayGen) Validate() error { return g.base.Validate() }

func (g *relayGen) AllocatePacketConn(c turn.AllocateListenerConfig) (net.PacketConn, net.Addr, error) {
	if c.Network != "udp4" {
		return nil, nil, errOnlyIPv4
	}
	// a RESERVATION-TOKEN carries a fixed port (EVEN-PORT reserves port+1): keep it inside the range
	if c.RequestedPort != 0 && (c.RequestedPort < g.minPort || c.RequestedPort > g.maxPort) {
		return nil, nil, errPortOutside
	}
	pc, addr, err := g.base.AllocatePacketConn(c)
	if err != nil {
		return nil, nil, err
	}
	return g.wrap(pc, c.UserID), addr, nil
}

func (g *relayGen) AllocateListener(turn.AllocateListenerConfig) (net.Listener, net.Addr, error) {
	return nil, nil, errNoTCPRelay
}

func (g *relayGen) AllocateConn(turn.AllocateConnConfig) (net.Conn, error) { return nil, errNoTCPRelay }

func (g *relayGen) clock() time.Time {
	if g.now == nil {
		return time.Now()
	}
	return g.now()
}

// wrap adds the rate cap, the own-port filter and the per-allocation meters; user is the TURN user id (hash tag).
func (g *relayGen) wrap(pc net.PacketConn, user string) net.PacketConn {
	return &limitedConn{PacketConn: pc, g: g, user: user, start: g.clock(),
		in: newBucket(g.bytesPerSec, g.bytesPerSec, g.now), out: newBucket(g.bytesPerSec, g.bytesPerSec, g.now)}
}

// blocked: anything that is not a UDP address, and the node's own addresses on a port that is not a relay port
// (its listeners, SSH, DNS, ...). Relay ports stay reachable so two phones on one node can talk.
func (g *relayGen) blocked(a net.Addr) bool {
	u, ok := a.(*net.UDPAddr)
	if !ok || u == nil {
		return true
	}
	if u.Port >= g.minPort && u.Port <= g.maxPort {
		return false
	}
	for _, ip := range g.own {
		if u.IP.Equal(ip) {
			return true
		}
	}
	return false
}

type limitedConn struct {
	net.PacketConn
	g        *relayGen
	in, out  *bucket
	user     string
	start    time.Time
	toPeer   meter // phone → relay → peer (WriteTo)
	fromPeer meter // peer → relay → phone (ReadFrom)
	once     sync.Once
}

func (c *limitedConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.g.blocked(addr) {
		c.g.stats.Dropped.Add(1)
		return len(p), nil // UDP: a dropped packet is not an error
	}
	if !c.out.take(len(p)) {
		c.g.stats.Dropped.Add(1)
		c.toPeer.drop()
		return len(p), nil
	}
	c.g.stats.Relayed.Add(int64(len(p)))
	c.toPeer.add(len(p), c.g.clock())
	return c.PacketConn.WriteTo(p, addr)
}

func (c *limitedConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil {
			return n, addr, err
		}
		if c.in.take(n) {
			c.g.stats.Relayed.Add(int64(n))
			c.fromPeer.add(n, c.g.clock())
			return n, addr, nil
		}
		c.g.stats.Dropped.Add(1)
		c.fromPeer.drop()
	}
}

// Close ends the allocation (pion closes the relay socket when the allocation goes) and logs its bit rates once.
func (c *limitedConn) Close() error {
	c.once.Do(c.logClosed)
	return c.PacketConn.Close()
}

// logClosed: no names, no addresses — the TURN user id is a hash tag, as in the M8 logs (D129).
func (c *limitedConn) logClosed() {
	if c.g.log == nil {
		return
	}
	d := c.g.clock().Sub(c.start)
	secs := math.Max(d.Seconds(), 1)
	to, from := c.toPeer.snapshot(), c.fromPeer.snapshot()
	c.g.log.Info("turn allocation closed", "user", c.user, "duration_s", int64(d.Seconds()),
		"to_peer_avg_kbps", kbps(to.total, secs), "to_peer_peak_kbps", kbps(to.peak, 1), "to_peer_dropped", to.dropped,
		"from_peer_avg_kbps", kbps(from.total, secs), "from_peer_peak_kbps", kbps(from.peak, 1), "from_peer_dropped", from.dropped,
		"rate_limited", to.dropped+from.dropped > 0)
}

// meter counts one direction's relayed bytes, its busiest one-second window and its rate-limiter drops.
type meter struct {
	mu                        sync.Mutex
	total, win, peak, dropped int64
	winStart                  time.Time
}

func (m *meter) add(n int, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.winStart.IsZero() || now.Sub(m.winStart) >= time.Second {
		m.peak = max(m.peak, m.win)
		m.win, m.winStart = 0, now
	}
	m.win += int64(n)
	m.total += int64(n)
}

func (m *meter) drop() { m.mu.Lock(); m.dropped++; m.mu.Unlock() }

type meterSnap struct{ total, peak, dropped int64 }

func (m *meter) snapshot() meterSnap {
	m.mu.Lock()
	defer m.mu.Unlock()
	return meterSnap{m.total, max(m.peak, m.win), m.dropped}
}

func kbps(bytes int64, secs float64) int64 {
	return int64(math.Round(float64(bytes) * 8 / 1000 / secs))
}

// bucket is a token bucket; the relay uses a one-second burst (burst = rate).
type bucket struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
	now    func() time.Time
}

func newBucket(perSec, burst int, now func() time.Time) *bucket {
	if now == nil {
		now = time.Now
	}
	return &bucket{rate: float64(perSec), burst: float64(burst), tokens: float64(burst), last: now(), now: now}
}

func (b *bucket) take(n int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	t := b.now()
	if d := t.Sub(b.last); d > 0 {
		b.tokens = math.Min(b.burst, b.tokens+d.Seconds()*b.rate)
	}
	b.last = t
	if b.tokens < float64(n) {
		return false
	}
	b.tokens -= float64(n)
	return true
}
