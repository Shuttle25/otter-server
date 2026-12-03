package replication

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/protobuf/proto"
	"ottermsg/server/internal/blobs"
	"ottermsg/server/internal/keys"
	pb "ottermsg/server/internal/proto/otterv1"
	"ottermsg/server/internal/records"
)

// syncBuf collects log output written from several goroutines.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *syncBuf) Write(p []byte) (int, error) { w.mu.Lock(); defer w.mu.Unlock(); return w.b.Write(p) }
func (w *syncBuf) String() string              { w.mu.Lock(); defer w.mu.Unlock(); return w.b.String() }

func signAt(t *testing.T, typ pb.RecordType, author []byte, payload proto.Message, k ed25519.PrivateKey, createdMs int64) *pb.Record {
	t.Helper()
	p, _ := proto.Marshal(payload)
	id := make([]byte, 16)
	rand.Read(id)
	r, err := records.Sign(&pb.RecordBody{Id: id, Type: typ, Author: author, CreatedMs: createdMs, Payload: p}, k)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func backupMetaPayload(version uint64, blob []byte, size int) *pb.BackupMeta {
	v := sha256.Sum256(bytes.Repeat([]byte{5}, 32))
	return &pb.BackupMeta{Version: version, Salt: bytes.Repeat([]byte{1}, 16), KdfMKib: 65536, KdfT: 3, KdfP: 1,
		AuthVerifier: v[:], BlobKey: blob, Size: uint64(size)}
}

// putBackup uploads a persistent blob to nd as u's phone would, then publishes a BACKUP_META naming it.
func putBackup(t *testing.T, nd *tnode, u *user, version uint64, data []byte, createdMs int64) (blob, meta []byte, rec *pb.Record) {
	t.Helper()
	return putBackupOn(t, []*tnode{nd}, u, version, data, createdMs)
}

// putBackupOn stores the same backup (records and chunks) on every node in nds.
func putBackupOn(t *testing.T, nds []*tnode, u *user, version uint64, data []byte, createdMs int64) (blob, meta []byte, rec *pb.Record) {
	t.Helper()
	ctx := context.Background()
	var hashes [][]byte
	for off := 0; off < len(data); off += records.BlobChunkSize {
		h := sha256.Sum256(data[off:min(off+records.BlobChunkSize, len(data))])
		hashes = append(hashes, h[:])
	}
	bm := &pb.BlobMeta{Size: uint64(len(data)), ChunkSize: records.BlobChunkSize, ChunkSha256: hashes, Persistent: true}
	brec := signAt(t, pb.RecordType_BLOB_META, u.id, bm, u.priv, time.Now().UnixMilli())
	blob = recordKeyOf(t, brec)
	rec = signAt(t, pb.RecordType_BACKUP_META, u.id, backupMetaPayload(version, blob, len(data)), u.priv, createdMs)
	for _, nd := range nds {
		if _, err := nd.svc.CreateBlob(ctx, u.id, brec); err != nil {
			t.Fatal(err)
		}
		for i := range hashes {
			off := i * records.BlobChunkSize
			if err := nd.svc.PutChunk(ctx, u.id, blob, uint32(i), data[off:min(off+records.BlobChunkSize, len(data))]); err != nil {
				t.Fatal(err)
			}
		}
		if err := nd.svc.PublishBackup(ctx, u.id, rec); err != nil {
			t.Fatal(err)
		}
	}
	return blob, recordKeyOf(t, rec), rec
}

func recordKeyOf(t *testing.T, r *pb.Record) []byte {
	var b pb.RecordBody
	if err := proto.Unmarshal(r.Body, &b); err != nil {
		t.Fatal(err)
	}
	return append(append([]byte{}, b.Author...), b.Id...)
}

// markNoBackups re-signs the mesh manifest with node i marked no_backups and returns node j's NodeInfo.
func markNoBackups(t *testing.T, m *mesh, i, j int) *pb.NodeInfo {
	man := m.nodes[0].svc.CurrentManifest()
	var nodes []*pb.NodeInfo
	var info *pb.NodeInfo
	for _, n := range man.Nodes {
		n = proto.Clone(n).(*pb.NodeInfo)
		if bytes.Equal(n.NodeId, m.nodes[i].id) {
			n.NoBackups = true
		}
		if bytes.Equal(n.NodeId, m.nodes[j].id) {
			info = n
		}
		nodes = append(nodes, n)
	}
	man2 := m.sign(pb.RecordType_MANIFEST, keys.ID16(m.netPub), &pb.Manifest{Version: 2, NetworkPub: m.netPub, Nodes: nodes}, m.netPriv)
	for _, nd := range m.nodes {
		if _, err := nd.svc.ImportRecord(context.Background(), man2); err != nil {
			t.Fatal(err)
		}
	}
	return info
}

func withBlobs(t *testing.T, nd *tnode) {
	bd, err := blobs.New(filepath.Join(t.TempDir(), "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	nd.svc.Blobs = bd
}

// peerConn opens a raw peer session to node `to` under node from's identity (the fake peer side).
func peerConn(t *testing.T, m *mesh, from, to int, toInfo *pb.NodeInfo) *websocket.Conn {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(m.nodes[to].srv.URL, "http")+"/x/peer", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.CloseNow() })
	c.SetReadLimit(maxFrame)
	if err := m.nodes[from].repl.dialHandshake(ctx, c, toInfo); err != nil {
		t.Fatal(err)
	}
	return c
}

// proofRig: node a (no_backups) holds anna's backup blob; fake peers under other nodes' identities answer a's
// queries (by default one, under node b's identity); real holder nodes keep the same backup.
type proofRig struct {
	t                  *testing.T
	m                  *mesh
	a, b               *tnode
	anna               *user
	data               []byte
	blob, meta         []byte
	metaRec            *pb.Record
	logs               *syncBuf
	mu                 sync.Mutex
	answer             func(q *pb.PeerProveQuery) *pb.PeerProve // node b's fake; nil result: no answer (an older peer)
	queries            []*pb.PeerProveQuery
	holdsQ             int
	viaB, viaC         func(r *proofRig, q *pb.PeerProveQuery) *pb.PeerProve
	metaCreated, nowMs int64
}

func newProofRig(t *testing.T, answer func(r *proofRig, q *pb.PeerProveQuery) *pb.PeerProve) *proofRig {
	return newProofRigN(t, 2, nil, map[int]func(r *proofRig, q *pb.PeerProveQuery) *pb.PeerProve{1: answer})
}

// newProofRigN: an n-node mesh, node 0 marked no_backups; holders also store anna's backup; fakes[i] answers a's
// proof queries in a peer session under node i's identity (fakes[1] can be replaced with setAnswer).
func newProofRigN(t *testing.T, n int, holders []int, fakes map[int]func(r *proofRig, q *pb.PeerProveQuery) *pb.PeerProve) *proofRig {
	m := newMesh(t, n, false)
	r := &proofRig{t: t, m: m, a: m.nodes[0], b: m.nodes[1], logs: &syncBuf{}}
	r.a.repl.log = slog.New(slog.NewTextHandler(r.logs, nil))
	if f := fakes[1]; f != nil {
		r.answer = func(q *pb.PeerProveQuery) *pb.PeerProve { return f(r, q) }
	}
	withBlobs(t, r.a)
	aInfo := markNoBackups(t, m, 0, 0)
	anna, entry := m.entry("anna")
	r.anna = anna
	nds := []*tnode{r.a}
	inject(t, r.a, entry)
	for _, i := range holders {
		withBlobs(t, m.nodes[i])
		inject(t, m.nodes[i], entry)
		nds = append(nds, m.nodes[i])
	}
	r.data = make([]byte, records.BlobChunkSize+5000) // two chunks
	rand.Read(r.data)
	r.metaCreated = time.Now().UnixMilli() - 10_000
	r.blob, r.meta, r.metaRec = putBackupOn(t, nds, r.anna, 2, r.data, r.metaCreated)
	for i, f := range fakes {
		answer := func(q *pb.PeerProveQuery) *pb.PeerProve { return f(r, q) }
		if i == 1 {
			answer = nil // r.answer, replaceable
		}
		r.fake(i, aInfo, answer)
	}
	return r
}

// fake runs a peer session to a under node i's identity: "held" to every holds query; proof queries go to answer
// (nil: r.answer). An answer with Req set keeps it (a mismatched req), otherwise it gets the query's.
func (r *proofRig) fake(i int, aInfo *pb.NodeInfo, answer func(q *pb.PeerProveQuery) *pb.PeerProve) {
	t, m := r.t, r.m
	c := peerConn(t, m, i, 0, aInfo)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		for {
			f, _, err := readFrame(ctx, c)
			if err != nil {
				return
			}
			switch k := f.Kind.(type) {
			case *pb.PeerFrame_HoldsQuery:
				r.mu.Lock()
				r.holdsQ++
				r.mu.Unlock()
				writeFrame(ctx, c, holdsFrame(k.HoldsQuery.Req, true)) // "held", whatever the truth
			case *pb.PeerFrame_ProveQuery:
				r.mu.Lock()
				r.queries = append(r.queries, k.ProveQuery)
				ans := answer
				if ans == nil {
					ans = r.answer
				}
				r.mu.Unlock()
				if p := ans(k.ProveQuery); p != nil {
					if p.Req == 0 {
						p.Req = k.ProveQuery.Req
					}
					writeFrame(ctx, c, &pb.PeerFrame{Kind: &pb.PeerFrame_Prove{Prove: p}})
				}
			}
		}
	}()
	id := m.nodes[i].id
	eventually(t, "a has the peer session", func() bool { return r.a.repl.reg.has(id) })
}

// relayTo returns an answer that forwards a's proof query to the real node holder through a peer session under
// node via's identity, and returns the holder's answer as its own.
func (r *proofRig) relayTo(via, holder int) func(r *proofRig, q *pb.PeerProveQuery) *pb.PeerProve {
	var c *websocket.Conn
	var mu sync.Mutex
	return func(r *proofRig, q *pb.PeerProveQuery) *pb.PeerProve {
		mu.Lock()
		defer mu.Unlock()
		if c == nil {
			c = peerConn(r.t, r.m, via, holder, nodeInfo(r.m, holder))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := writeFrame(ctx, c, &pb.PeerFrame{Kind: &pb.PeerFrame_ProveQuery{ProveQuery: q}}); err != nil {
			return nil
		}
		for {
			f, _, err := readFrame(ctx, c)
			if err != nil {
				return nil
			}
			if p := f.GetProve(); p != nil && p.Req == q.Req {
				return &pb.PeerProve{Digest: p.Digest, SupersededBy: p.SupersededBy}
			}
		}
	}
}

func nodeInfo(m *mesh, i int) *pb.NodeInfo {
	for _, n := range m.nodes[0].svc.CurrentManifest().Nodes {
		if bytes.Equal(n.NodeId, m.nodes[i].id) {
			return n
		}
	}
	return nil
}

func (r *proofRig) round() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r.a.repl.handoffOnce(ctx)
}

func (r *proofRig) proveQueries() []*pb.PeerProveQuery {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*pb.PeerProveQuery(nil), r.queries...)
}

func (r *proofRig) setAnswer(f func(q *pb.PeerProveQuery) *pb.PeerProve) {
	r.mu.Lock()
	r.answer = f
	r.mu.Unlock()
}

func (r *proofRig) kept() bool {
	r.t.Helper()
	ctx := context.Background()
	p, err := r.a.st.BlobPersistent(ctx, r.blob)
	held, err2 := r.a.st.Holds(ctx, r.blob)
	if err != nil || err2 != nil {
		r.t.Fatal(err, err2)
	}
	gone, _ := r.a.st.BlobGone(ctx, r.blob)
	return p && held && !gone
}

// honestDigest: what node prover answers when it holds the bytes (D167: nonce ‖ prover node id ‖ ciphertext).
func (r *proofRig) honestDigest(q *pb.PeerProveQuery, prover []byte) []byte {
	h := sha256.New()
	h.Write(q.Nonce)
	h.Write(prover)
	h.Write(r.data)
	return h.Sum(nil)
}

// D167: a peer that says "held" and answers the proof with made-up bytes (or nothing in the digest) never makes the
// node with no_backups drop the only copy; each round asks again with a fresh nonce.
func TestHandoffLyingPeerKeepsCopy(t *testing.T) {
	r := newProofRig(t, func(r *proofRig, q *pb.PeerProveQuery) *pb.PeerProve {
		d := make([]byte, 32)
		rand.Read(d)
		return &pb.PeerProve{Digest: d}
	})
	r.round()
	r.round()
	if !r.kept() {
		t.Fatal("a lying peer made the node drop its backup copy")
	}
	qs := r.proveQueries()
	if len(qs) != 2 {
		t.Fatalf("%d proof queries over two rounds, want 2", len(qs))
	}
	if len(qs[0].Nonce) != 32 || bytes.Equal(qs[0].Nonce, qs[1].Nonce) || !bytes.Equal(qs[0].RecordKey, r.blob) {
		t.Fatalf("nonces %x / %x: want fresh 32-byte nonces for the blob", qs[0].Nonce, qs[1].Nonce)
	}
	if !strings.Contains(r.logs.String(), "handoff: proof failed") {
		t.Fatalf("no 'handoff: proof failed' log line:\n%s", r.logs.String())
	}
	for _, p := range []*pb.PeerProve{{}, {Digest: []byte{}}, {Digest: make([]byte, 32)}} {
		r.setAnswer(func(q *pb.PeerProveQuery) *pb.PeerProve { return p })
		r.round()
		if !r.kept() {
			t.Fatalf("answer %v dropped the copy", p)
		}
	}
	// the right digest, but for an earlier nonce (a replay) is no proof either
	old := qs[0]
	r.setAnswer(func(q *pb.PeerProveQuery) *pb.PeerProve { return &pb.PeerProve{Digest: r.honestDigest(old, r.b.id)} })
	r.round()
	if !r.kept() {
		t.Fatal("a replayed digest dropped the copy")
	}
	if n := r.a.repl.HandoffWaiting(); n != 1 {
		t.Fatalf("handoff waiting %d, want 1", n)
	}
}

// D167: a peer that hashes the real bytes after our nonce proves it holds them; the BACKUP_META after it is handed
// off as before (PeerHolds only, D113).
func TestHandoffHonestPeerDeletes(t *testing.T) {
	r := newProofRig(t, func(r *proofRig, q *pb.PeerProveQuery) *pb.PeerProve {
		return &pb.PeerProve{Digest: r.honestDigest(q, r.b.id)}
	})
	r.round()
	if r.kept() {
		t.Fatalf("an honest proof did not hand the blob off:\n%s", r.logs.String())
	}
	qs := r.proveQueries()
	if len(qs) != 1 || len(qs[0].Nonce) != 32 {
		t.Fatalf("proof queries %v", qs)
	}
	r.round() // now the BACKUP_META: PeerHolds alone, no proof query
	if _, err := r.a.st.Get(context.Background(), r.meta); err == nil {
		t.Fatal("backup meta not handed off")
	}
	if n := len(r.proveQueries()); n != 1 {
		t.Fatalf("%d proof queries, want 1 (meta items need none)", n)
	}
	if n := r.a.repl.HandoffWaiting(); n != 0 {
		t.Fatalf("handoff waiting %d after the handoff", n)
	}
}

// D167: a peer that no longer holds our version 2 shows anna's signed version 3 (or the same version written later).
func TestHandoffSupersededDeletes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version uint64
		later   int64
	}{{"higher version", 3, -60_000}, {"same version, later", 2, 1}} {
		t.Run(tc.name, func(t *testing.T) {
			r := newProofRig(t, func(r *proofRig, q *pb.PeerProveQuery) *pb.PeerProve {
				other := append(append([]byte{}, r.anna.id...), bytes.Repeat([]byte{9}, 16)...)
				return &pb.PeerProve{SupersededBy: signAt(t, pb.RecordType_BACKUP_META, r.anna.id,
					backupMetaPayload(tc.version, other, 1000), r.anna.priv, r.metaCreated+tc.later)}
			})
			r.round()
			if r.kept() {
				t.Fatalf("a valid supersession did not hand the blob off:\n%s", r.logs.String())
			}
			if len(r.proveQueries()) != 1 {
				t.Fatal("no proof query")
			}
		})
	}
}

// D167: a supersession that does not verify keeps the copy: another author's meta, anna's author with another key's
// signature, an older or equal-but-earlier version, or a "newer" meta naming the very blob we hold.
func TestHandoffForgedSupersessionKeeps(t *testing.T) {
	r := newProofRig(t, func(r *proofRig, q *pb.PeerProveQuery) *pb.PeerProve { return &pb.PeerProve{} })
	bob := r.m.register(0, "bob")
	other := append(append([]byte{}, r.anna.id...), bytes.Repeat([]byte{9}, 16)...)
	bobBlob := append(append([]byte{}, bob.id...), bytes.Repeat([]byte{9}, 16)...)
	for _, tc := range []struct {
		name string
		rec  *pb.Record
	}{
		{"another author", signAt(t, pb.RecordType_BACKUP_META, bob.id, backupMetaPayload(3, bobBlob, 1000), bob.priv, r.metaCreated+1)},
		{"another author naming anna's blob", signAt(t, pb.RecordType_BACKUP_META, bob.id, backupMetaPayload(3, other, 1000), bob.priv, r.metaCreated+1)},
		{"anna's name, bob's signature", signAt(t, pb.RecordType_BACKUP_META, r.anna.id, backupMetaPayload(3, other, 1000), bob.priv, r.metaCreated+1)},
		{"older version", signAt(t, pb.RecordType_BACKUP_META, r.anna.id, backupMetaPayload(1, other, 1000), r.anna.priv, r.metaCreated+1000)},
		{"same version, earlier", signAt(t, pb.RecordType_BACKUP_META, r.anna.id, backupMetaPayload(2, other, 1000), r.anna.priv, r.metaCreated-1)},
		{"same version, same time", signAt(t, pb.RecordType_BACKUP_META, r.anna.id, backupMetaPayload(2, other, 1000), r.anna.priv, r.metaCreated)},
		{"newer, same blob", signAt(t, pb.RecordType_BACKUP_META, r.anna.id, backupMetaPayload(3, r.blob, len(r.data)), r.anna.priv, r.metaCreated+1)},
		{"not a backup meta", signAt(t, pb.RecordType_BLOB_FETCHED, r.anna.id, &pb.BlobFetched{BlobKey: r.blob}, r.anna.priv, r.metaCreated+1)},
		{"our own meta", r.metaRec},
		{"garbage", &pb.Record{Body: []byte{1, 2, 3}, Signature: make([]byte, 64)}},
	} {
		r.setAnswer(func(q *pb.PeerProveQuery) *pb.PeerProve { return &pb.PeerProve{SupersededBy: tc.rec} })
		r.round()
		if !r.kept() {
			t.Fatalf("%s: a forged supersession dropped the copy", tc.name)
		}
	}
	if !strings.Contains(r.logs.String(), "handoff: proof failed") {
		t.Fatal("no 'handoff: proof failed' log line")
	}
}

// D167: an older peer never answers PeerProveQuery: the copy stays and status counts the blob as waiting.
func TestHandoffOldPeerWaits(t *testing.T) {
	old := handoffProofTimeout
	handoffProofTimeout = 300 * time.Millisecond
	t.Cleanup(func() { handoffProofTimeout = old })
	r := newProofRig(t, func(r *proofRig, q *pb.PeerProveQuery) *pb.PeerProve { return nil })
	r.round()
	if !r.kept() {
		t.Fatal("a peer that never proved made the node drop its copy")
	}
	if len(r.proveQueries()) != 1 {
		t.Fatal("no proof query sent")
	}
	if n := r.a.repl.HandoffWaiting(); n != 1 {
		t.Fatalf("handoff waiting %d, want 1", n)
	}
	if !strings.Contains(r.logs.String(), "handoff: proof failed") {
		t.Fatal("no 'handoff: proof failed' log line")
	}
}

// proverRig: real node b (keeps backups) holds anna's backup; a fake peer under node a's identity asks for proofs.
type proverRig struct {
	m    *mesh
	b    *tnode
	anna *user
	c    *websocket.Conn
	req  uint64
}

func newProverRig(t *testing.T) *proverRig {
	m := newMesh(t, 2, false)
	withBlobs(t, m.nodes[1])
	bInfo := nodeInfo(m, 1)
	p := &proverRig{m: m, b: m.nodes[1], anna: m.register(1, "anna")}
	p.c = peerConn(t, m, 0, 1, bInfo)
	return p
}

func (p *proverRig) ask(t *testing.T, key, nonce []byte) uint64 {
	p.req++
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := writeFrame(ctx, p.c, &pb.PeerFrame{Kind: &pb.PeerFrame_ProveQuery{ProveQuery: &pb.PeerProveQuery{Req: p.req, RecordKey: key, Nonce: nonce}}}); err != nil {
		t.Fatal(err)
	}
	return p.req
}

func (p *proverRig) answer(t *testing.T, req uint64) *pb.PeerProve {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for {
		f, _, err := readFrame(ctx, p.c)
		if err != nil {
			t.Fatalf("no answer to proof %d: %v", req, err)
		}
		if pr := f.GetProve(); pr != nil && pr.Req == req {
			return pr
		}
	}
}

func (p *proverRig) prove(t *testing.T, key, nonce []byte) *pb.PeerProve {
	t.Helper()
	return p.answer(t, p.ask(t, key, nonce))
}

// The proving side (D167): SHA-256(nonce ‖ ciphertext) for a blob held; the newer signed meta for a superseded one;
// nothing for an unknown key, a malformed nonce or key.
func TestProveAnswers(t *testing.T) {
	p := newProverRig(t)
	nonce := make([]byte, 32)
	rand.Read(nonce)
	unknown := append(append([]byte{}, p.anna.id...), bytes.Repeat([]byte{3}, 16)...)
	if a := p.prove(t, unknown, nonce); len(a.Digest) != 0 || a.SupersededBy != nil {
		t.Fatalf("unknown key, no backup: answered %x / %v, want nothing", a.Digest, a.SupersededBy)
	}
	data := make([]byte, 2*records.BlobChunkSize+10)
	rand.Read(data)
	blob, _, _ := putBackup(t, p.b, p.anna, 1, data, time.Now().UnixMilli()-1000)
	want := sha256.Sum256(append(append(append([]byte{}, nonce...), p.b.id...), data...))
	if a := p.prove(t, blob, nonce); !bytes.Equal(a.Digest, want[:]) || a.SupersededBy != nil {
		t.Fatalf("digest %x, want %x", a.Digest, want)
	}
	for name, q := range map[string][2][]byte{
		"short nonce":  {blob, nonce[:31]},
		"long nonce":   {blob, append(append([]byte{}, nonce...), 1)},
		"no nonce":     {blob, nil},
		"short key":    {blob[:31], nonce},
		"unknown user": {bytes.Repeat([]byte{4}, 32), nonce},
	} {
		if a := p.prove(t, q[0], q[1]); len(a.Digest) != 0 || a.SupersededBy != nil {
			t.Fatalf("%s: answered %x / %v, want nothing", name, a.Digest, a.SupersededBy)
		}
	}
	_, _, rec2 := putBackup(t, p.b, p.anna, 2, data[:1000], time.Now().UnixMilli())
	a := p.prove(t, blob, nonce)
	if len(a.Digest) != 0 || a.SupersededBy == nil || !proto.Equal(a.SupersededBy, rec2) {
		t.Fatalf("superseded blob: digest %x, superseded_by %v", a.Digest, a.SupersededBy)
	}
}

// One proof at a time per session (D167): a second query while one is running is answered "not held" at once.
func TestProveOneAtATimePerSession(t *testing.T) {
	p := newProverRig(t)
	data := make([]byte, 1000)
	rand.Read(data)
	blob, _, _ := putBackup(t, p.b, p.anna, 1, data, time.Now().UnixMilli()-1000)
	release := make(chan struct{})
	started := make(chan struct{}, 4)
	proveHook = func() { started <- struct{}{}; <-release }
	t.Cleanup(func() { proveHook = nil })
	nonce := make([]byte, 32)
	first := p.ask(t, blob, nonce)
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the proof never started")
	}
	second := p.prove(t, blob, nonce)
	if len(second.Digest) != 0 {
		t.Fatal("a second proof ran while the first was still reading")
	}
	close(release)
	if a := p.answer(t, first); len(a.Digest) != 32 {
		t.Fatal("the first proof was not answered")
	}
	if a := p.prove(t, blob, nonce); len(a.Digest) != 32 {
		t.Fatal("the slot was not released")
	}
}

// D167 relay attack: b holds nothing, forwards our query to c (an honest holder) and returns c's answer as its own.
// c's digest names c, we expect one naming b: no match, so b never counts and the copy stays although c alone
// proves (need = 2).
func TestHandoffRelayingPeerKeepsCopy(t *testing.T) {
	r := newProofRigN(t, 4, []int{2}, map[int]func(*proofRig, *pb.PeerProveQuery) *pb.PeerProve{
		1: (*proofRig).relayB, 2: (*proofRig).relayC})
	r.round()
	if !r.kept() {
		t.Fatal("a relayed proof made the node drop its copy")
	}
	if n := len(r.proveQueries()); n != 2 {
		t.Fatalf("%d proof queries, want 2 (b and c)", n)
	}
	// exactly one failure, the relay's: c's own (forwarded) proof is good, so only b's relayed answer fails
	if n := strings.Count(r.logs.String(), "handoff: proof failed"); n != 1 || !strings.Contains(r.logs.String(), "wrong digest") {
		t.Fatalf("want one 'wrong digest' failure (the relay), got %d:\n%s", n, r.logs.String())
	}
	if n := r.a.repl.HandoffWaiting(); n != 1 {
		t.Fatalf("handoff waiting %d, want 1", n)
	}
}

// relayB: b's fake forwards to the real holder c through a session under d's identity; relayC: c's fake forwards to
// the real c through a session under b's identity (an honest answer: it names c, and we asked c).
func (r *proofRig) relayB(q *pb.PeerProveQuery) *pb.PeerProve {
	r.mu.Lock()
	if r.viaB == nil {
		r.viaB = r.relayTo(3, 2)
	}
	f := r.viaB
	r.mu.Unlock()
	return f(r, q)
}

func (r *proofRig) relayC(q *pb.PeerProveQuery) *pb.PeerProve {
	r.mu.Lock()
	if r.viaC == nil {
		r.viaC = r.relayTo(1, 2)
	}
	f := r.viaC
	r.mu.Unlock()
	return f(r, q)
}

// Two confirmations needed (D113): one honest proof and one lie keep the copy.
func TestHandoffOneHonestOneLiarKeeps(t *testing.T) {
	r := newProofRigN(t, 3, nil, map[int]func(*proofRig, *pb.PeerProveQuery) *pb.PeerProve{
		1: func(r *proofRig, q *pb.PeerProveQuery) *pb.PeerProve {
			return &pb.PeerProve{Digest: r.honestDigest(q, r.b.id)}
		},
		2: func(r *proofRig, q *pb.PeerProveQuery) *pb.PeerProve {
			d := make([]byte, 32)
			rand.Read(d)
			return &pb.PeerProve{Digest: d}
		},
	})
	r.round()
	if !r.kept() {
		t.Fatal("one proof of two needed dropped the copy")
	}
	if n := len(r.proveQueries()); n != 2 {
		t.Fatalf("%d proof queries, want 2", n)
	}
	// both honest: handed off (the rig itself is sound)
	r2 := newProofRigN(t, 3, nil, map[int]func(*proofRig, *pb.PeerProveQuery) *pb.PeerProve{
		1: func(r *proofRig, q *pb.PeerProveQuery) *pb.PeerProve {
			return &pb.PeerProve{Digest: r.honestDigest(q, r.b.id)}
		},
		2: func(r *proofRig, q *pb.PeerProveQuery) *pb.PeerProve {
			return &pb.PeerProve{Digest: r.honestDigest(q, r.m.nodes[2].id)}
		},
	})
	r2.round()
	if r2.kept() {
		t.Fatalf("two honest proofs did not hand off:\n%s", r2.logs.String())
	}
}

// An answer under another req id is no answer to our query: ignored, the query times out, the copy stays.
func TestHandoffMismatchedReqIgnored(t *testing.T) {
	old := handoffProofTimeout
	handoffProofTimeout = 300 * time.Millisecond
	t.Cleanup(func() { handoffProofTimeout = old })
	r := newProofRig(t, func(r *proofRig, q *pb.PeerProveQuery) *pb.PeerProve {
		return &pb.PeerProve{Req: q.Req + 1000, Digest: r.honestDigest(q, r.b.id)}
	})
	r.round()
	if !r.kept() {
		t.Fatal("an answer to another req made the node drop its copy")
	}
	if !strings.Contains(r.logs.String(), "no answer") {
		t.Fatalf("want a 'no answer' failure:\n%s", r.logs.String())
	}
	if n := r.a.repl.HandoffWaiting(); n != 1 {
		t.Fatalf("handoff waiting %d, want 1", n)
	}
}
