# M10 manual test (video calls: relay rate, bit-rate log line)

Server 0.12.0 (`m10-video` branch). Phone-side rows are in `otter-android/docs/m10-manual-test.md`. Local rows ran on
2026-11-26 on the development PC (no root, nothing installed, the regular `.dev-mesh/` left alone). "—" = not run
yet (owner: the real nodes).

## Automated checks

```bash
export PATH=/usr/lib/go-1.26/bin:$HOME/go/bin:$PATH
nice -n 15 ionice -c3 make check                                   # vet + go test -race
nice -n 15 ionice -c3 go test -p 4 ./internal/meshsim/ -run 'Turn|CallRelay|RelayLogs' -count=3 -race -v
# scripts_test writes into dist/: run it in a copy of the tree
T=$(mktemp -d); git ls-files -z | xargs -0 tar -c | tar -x -C "$T"; (cd "$T" && bash deploy/test/scripts_test.sh); rm -rf "$T"
```

## Local run

The throwaway two-node network `x`/`y` with TURN exactly as in `docs/m8-manual-test.md` ("Local two-node run"): its
own temp directory, dev passphrase, `--plain` endpoints on the PC's LAN address (`192.168.x.y`), `[mesh] allow_plain`,
`x` TURN on 3478, `y` on 3479, shared relay range 49160–49200, `allow_private_peers = true`, **no `relay_kbps`**, no
FCM key. Binaries from `make build` on `m10-video`. Two emulators (A on `x`, B pinned to `y`), relay-only, ran the
phone rows 1–12 (about 7 calls, 1–10 min each, cameras on/off, camera switches, PiP, saver, a 200 kbit/s throttle).

Log lines seen (time stamps removed, user tags replaced by `<tag>`):

```
{"level":"INFO","msg":"turn on","udp":":3478","tcp":":3478","tls":"","relay":"192.168.x.y","ports":"49160-49200","relay_kbps":2000}
{"level":"INFO","msg":"turn allocation closed","user":"<tag>","duration_s":392,"to_peer_avg_kbps":31,"to_peer_peak_kbps":192,"to_peer_dropped":0,"from_peer_avg_kbps":5,"from_peer_peak_kbps":19,"from_peer_dropped":0,"rate_limited":false}
{"level":"INFO","msg":"turn allocation closed","user":"<tag>","duration_s":117,"to_peer_avg_kbps":136,"to_peer_peak_kbps":515,"to_peer_dropped":0,"from_peer_avg_kbps":6,"from_peer_peak_kbps":32,"from_peer_dropped":0,"rate_limited":false}
{"level":"INFO","msg":"turn allocation closed","user":"<tag>","duration_s":591,"to_peer_avg_kbps":129,"to_peer_peak_kbps":3152,"to_peer_dropped":0,"from_peer_avg_kbps":71,"from_peer_peak_kbps":367,"from_peer_dropped":0,"rate_limited":false}
```

The first closed line is a whole call with «Экономить трафик» on (peak 192 kbit/s), the second a 2-min call with
camera switches, the third the long first call (see the note on row 3). Totals after the run: `x` 28 closed lines,
`y` 18; no line with `"rate_limited":true`; no names, IPs or ports in any closed line; `turn.stats.json`
`allocations 0` on both nodes after the last hang-up.

## Rows

| # | Step | Expected | Result |
|---|------|----------|--------|
| 1 | `make check`, meshsim `Turn\|CallRelay\|RelayLogs` ×3, `scripts_test.sh` (scratch copy) | ok | PASS 2026-11-26: `make check` exit 0; meshsim 4 tests × 3 pass (`TestCallRelayAcrossNodes`, `TestTurnCredentialsAreNodeLocal`, `TestTurnOffNode`, `TestTurnRelayLogsBitRatesWhenAnAllocationCloses`); `scripts test: ok` in a copy of the tree (removed afterwards) |
| 2 | local nodes without `relay_kbps` | `turn on` line has `"relay_kbps":2000` | PASS 2026-11-26 (both nodes) |
| 3 | video call on the local nodes, then hang up | one `turn allocation closed` line per allocation, no names or IPs, peaks ≤ 2000 | PASS 2026-11-26 except one peak (note): one line per allocation on each node at hang-up (plus one allocation that closed mid-call during the 200 kbit/s throttle), no names or IPs, `rate_limited` false everywhere; peaks 0–835 kbit/s, but one line 3152 |
| 4 | (owner) every node after `upgrade-all.sh 0.12.0` | `deploy/status.sh` VERSION 0.12.0, TURN on | — |
| 5 | (owner) `turn-kbps.sh LABEL 2000` on every node | `LABEL: TURN relay_kbps = 2000`; journal `turn on … "relay_kbps":2000` | — |
| 6 | (owner) after the 5-min video call | `turn allocation closed` lines on the nodes used, peak ≤ 2000, `rate_limited` false | — |

Note on row 3: the 3152 kbit/s peak is a single one-second window of A's allocation in the first 10-minute call
(camera start, camera switches, PiP, in-call saver toggles), with no drops (`to_peer_dropped` 0, average 129). The
relay's token bucket holds one second of `relay_kbps`, so one window can carry up to twice the rate after a quieter
moment; the limiter worked as built. A repeat with three camera switches peaked at 515. Likely a burst of queued
emulator packets; not confirmed. If the owner wants "peak ≤ relay_kbps" as a hard rule, the bucket would need a
smaller burst (a decision; not changed here). Row 6 checks it with real phones.
