package tiles

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ErrMissing = errors.New("map piece does not exist upstream")
	ErrBusy    = errors.New("map upstream busy")
)

const (
	fetchTimeout   = 15 * time.Second // also bounds a shared fetch whose callers all gave up
	tileJSONMax    = 64 << 10
	tileJSONMaxAge = 24 * time.Hour
	tileJSONRetry  = time.Minute // after a failed re-resolve the old template is kept this long
	missBurst      = 16          // consecutive 404s that make a TileJSON source re-resolve
	ratePerSec     = 20
	rateBurst      = 20
	maxRedirects   = 5
	maxInFlight    = 32 // distinct pieces being fetched at once; bounds memory against a slow upstream
	drainMax       = 4 << 10
)

// Upstream fetches map pieces over HTTPS from a TileJSON URL (resolved to tiles[0]) or a {z}/{x}/{y} URL template.
// Concurrent fetches of one piece share a single request; at most ratePerSec requests per second leave the node.
// Safe for concurrent use.
type Upstream struct {
	src       string
	hc        *http.Client
	now       func() time.Time // test hook
	resolveMu sync.Mutex       // one TileJSON resolve at a time

	mu     sync.Mutex
	tmpl   string
	tmplAt time.Time
	misses int
	flight map[key]*call
	bucket tokenBucket
}

type call struct {
	done    chan struct{}
	data    []byte
	err     error
	callers int // guarded by Upstream.mu; lets tests see a caller join
}

// tokenBucket allows rate tokens per second with the given burst; guarded by Upstream.mu.
type tokenBucket struct {
	tokens float64
	last   time.Time
}

func (b *tokenBucket) take(now time.Time) bool {
	if b.last.IsZero() {
		b.tokens = rateBurst
	} else if d := now.Sub(b.last).Seconds(); d > 0 {
		b.tokens = min(rateBurst, b.tokens+d*ratePerSec)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// NewHTTPClient is the production client for NewUpstream.
func NewHTTPClient() *http.Client { return &http.Client{Timeout: fetchTimeout} }

// NewUpstream fetches through a copy of hc that refuses redirects to anything but https.
func NewUpstream(src string, hc *http.Client) *Upstream {
	c := *hc
	prev := c.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return fmt.Errorf("tiles: redirect to non-https %s", req.URL.Scheme)
		}
		if len(via) >= maxRedirects {
			return errors.New("tiles: too many redirects")
		}
		if prev != nil {
			return prev(req, via)
		}
		return nil
	}
	return &Upstream{src: src, hc: &c, now: time.Now, flight: map[key]*call{}}
}

// Fetch returns the checked piece z/x/y. ErrMissing: upstream has no such piece; ErrBusy: the node's upstream
// rate is used up or maxInFlight pieces are already being fetched (nothing was sent); ErrBadPiece: upstream sent
// something unusable. A caller whose ctx ends stops waiting; the shared request carries on for the other callers.
// The returned slice is shared by all callers that waited for the same piece and must not be modified.
// Error texts never contain the coordinates or the piece URL (z14 pins a user's area; errors get logged).
func (u *Upstream) Fetch(ctx context.Context, z, x, y uint32) ([]byte, error) {
	if !Valid(z, x, y) {
		return nil, ErrBadCoord
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	k := key{z, x, y}
	u.mu.Lock()
	c, ok := u.flight[k]
	if !ok {
		if len(u.flight) >= maxInFlight || !u.bucket.take(u.now()) {
			u.mu.Unlock()
			return nil, ErrBusy
		}
		c = &call{done: make(chan struct{})}
		u.flight[k] = c
		go u.run(context.WithoutCancel(ctx), k, c)
	}
	c.callers++
	u.mu.Unlock()
	select {
	case <-c.done:
		return c.data, c.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (u *Upstream) run(ctx context.Context, k key, c *call) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	c.data, c.err = u.fetch(ctx, k)
	u.mu.Lock()
	delete(u.flight, k)
	u.mu.Unlock()
	close(c.done)
}

func (u *Upstream) fetch(ctx context.Context, k key) ([]byte, error) {
	tmpl, err := u.template(ctx)
	if err != nil {
		return nil, err
	}
	target := strings.NewReplacer(
		"{z}", strconv.FormatUint(uint64(k.z), 10),
		"{x}", strconv.FormatUint(uint64(k.x), 10),
		"{y}", strconv.FormatUint(uint64(k.y), 10),
	).Replace(tmpl)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, errors.New("tiles: upstream request: bad template")
	}
	resp, err := u.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("tiles: upstream: %w", stripURL(err))
	}
	defer closeBody(resp)
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusNoContent:
		u.miss()
		return nil, ErrMissing
	default:
		return nil, fmt.Errorf("tiles: upstream status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxPiece+1))
	if err != nil {
		return nil, fmt.Errorf("tiles: upstream read: %w", stripURL(err))
	}
	if err := Check(data); err != nil {
		return nil, err
	}
	u.mu.Lock()
	u.misses = 0
	u.mu.Unlock()
	return data, nil
}

// stripURL drops the request URL that *url.Error carries (it holds the piece coordinates); the inner error stays,
// so errors.Is(err, context.DeadlineExceeded) etc. keep working.
func stripURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// closeBody drains a little of the body so the connection can be reused, then closes it.
func closeBody(resp *http.Response) {
	io.Copy(io.Discard, io.LimitReader(resp.Body, drainMax))
	resp.Body.Close()
}

// miss counts a 404/204; a burst of them makes a TileJSON source re-resolve on the next fetch (the template
// may point at an old planet version).
func (u *Upstream) miss() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.misses++
	if u.misses >= missBurst && !isTemplate(u.src) {
		u.misses = 0
		u.tmplAt = time.Time{}
	}
}

func isTemplate(s string) bool { return strings.Contains(s, "{z}") }

func checkTemplate(t string) error {
	if !strings.HasPrefix(t, "https://") || len(t) == len("https://") {
		return errors.New("tiles: upstream must be https")
	}
	for _, p := range []string{"{z}", "{x}", "{y}"} {
		if !strings.Contains(t, p) {
			return fmt.Errorf("tiles: upstream template lacks %s", p)
		}
	}
	return nil
}

// template returns the URL template, resolving a TileJSON source when it is unknown or older than a day.
func (u *Upstream) template(ctx context.Context) (string, error) {
	if isTemplate(u.src) {
		return u.src, checkTemplate(u.src)
	}
	fresh := func() (string, bool) {
		u.mu.Lock()
		defer u.mu.Unlock()
		return u.tmpl, u.tmpl != "" && u.now().Sub(u.tmplAt) < tileJSONMaxAge
	}
	if t, ok := fresh(); ok {
		return t, nil
	}
	u.resolveMu.Lock()
	defer u.resolveMu.Unlock()
	if t, ok := fresh(); ok {
		return t, nil
	}
	t, err := u.resolve(ctx)
	u.mu.Lock()
	defer u.mu.Unlock()
	if err != nil {
		if u.tmpl == "" {
			return "", err
		}
		u.tmplAt = u.now().Add(tileJSONRetry - tileJSONMaxAge) // keep the old one, retry in a minute
		return u.tmpl, nil
	}
	u.tmpl, u.tmplAt, u.misses = t, u.now(), 0
	return t, nil
}

func (u *Upstream) resolve(ctx context.Context) (string, error) {
	if !strings.HasPrefix(u.src, "https://") {
		return "", errors.New("tiles: upstream must be https")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.src, nil)
	if err != nil {
		return "", errors.New("tiles: tilejson request: bad url")
	}
	resp, err := u.hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("tiles: tilejson: %w", stripURL(err))
	}
	defer closeBody(resp)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("tiles: tilejson status %d", resp.StatusCode)
	}
	var tj struct {
		Tiles []string `json:"tiles"`
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, tileJSONMax+1))
	if err != nil {
		return "", fmt.Errorf("tiles: tilejson read: %w", stripURL(err))
	}
	if len(body) > tileJSONMax {
		return "", errors.New("tiles: tilejson too large")
	}
	if err := json.Unmarshal(body, &tj); err != nil {
		return "", fmt.Errorf("tiles: tilejson: %w", err)
	}
	if len(tj.Tiles) == 0 {
		return "", errors.New("tiles: tilejson has no tiles")
	}
	if err := checkTemplate(tj.Tiles[0]); err != nil {
		return "", err
	}
	return tj.Tiles[0], nil
}
