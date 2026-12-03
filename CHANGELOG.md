# Changelog — Otter node and admin tools

All notable changes to `otter-node`, `otter-admin` and the deploy scripts. Dates are build dates (UTC).
Design decisions are numbered `Dnnn` in [otter-docs](https://github.com/Shuttle25/otter-docs) `00-decisions.md`;
milestones are in `09-roadmap.md`. App changes are in
[otter-android/CHANGELOG.md](https://github.com/Shuttle25/otter-android/blob/main/CHANGELOG.md).

## 0.14.0 — 2026-12-01 — M17 security pass (app 0.20.0)

- Proto: `LoginRequest.app_version = 5` / `client = 6` (`ClientKind`), `PeerTunnelOpen.source = 2`, peer frames
  `PeerProveQuery` / `PeerProve` (18/19), `FirstSeen` / `FirstSeenList`. Migration 0016 (`prekeys.created_ms`,
  `prekeys.record_key`, `first_seen`, `app_versions`).
- Prekeys (D163): the signed and Kyber prekeys come from the `PREKEYS` record with the newest `created_ms` (tie: the
  larger record key), not the one that arrived last; `register` refuses prekeys dated more than 5 min ahead; a
  replicated record more than 24 h ahead keeps its record and one-time keys but never replaces the signed/Kyber keys.
- App versions (D165): the node keeps the last (client, version) per account for 30 days and reports counts only:
  ` apps=phone:24×3,23×1,?×1;desktop:2×1` in `status --line`, `apps` in `status.json`, `otter_app_versions`.
  `otter-admin manifest sign --min-app N` (0 clears, left out keeps); `manifest show` prints `min_app_version`.
- Restore tunnel (D166): the relay sends the phone's source; the target limits per phone
  (`tunnel:<relay>/<source>`) with a 4× overall cap per relay. The target now learns a tunnelled phone's IPv4 address
  or IPv6 /64 (24 h in `auth_failures`, 10 min in memory, never logged).
- Proof of storage (D167): a `no_backups` node deletes a backup blob only after each required peer proves it
  (SHA-256 of a fresh nonce, the prover's node id and the blob) or shows a newer signed backup meta. Proof failures
  are logged (`handoff: proof failed`) and retried; ` handoff=waiting:N` in `status --line`, `otter_handoff_waiting`.
- Argon2 profile 2 (D168): `backup.auth` answers unknown names and every decoy with 131072/4/1 (P2); real backups
  answer their own numbers.
- `admin.first_seen` (each node's first time it saw an account) and `otter-admin user list` flags
  `⚠ invite predates inviter's revocation` / `⚠ invite used late`, using the earliest time across nodes (D169).
- Docs: network key leaked or lost runbook ([08](https://github.com/Shuttle25/otter-docs/blob/main/08-operations.md)).

### Upgrade notes

- Upgrade **all** nodes promptly (`deploy/upgrade-all.sh 0.14.0`): decoys answer P2 numbers only on 0.14.0 nodes, so
  the decoy leak (a P1 answer marks a member without a backup) lasts until the last node is updated.
- Upgrade the backup nodes **before** the `no_backups` node. While nodes are mixed, a `no_backups` node keeps its
  backups (older peers never prove), shows `handoff=waiting:N` and logs `handoff: proof failed`; that is expected and
  clears once its peers run 0.14.0.
- `--min-app` only shows a banner from app 0.20.0 on; older apps ignore it. For the cut-over, read the `apps=` part of
  each node's status line (`deploy/status.sh`).
- Then release app 0.20.0 (`deploy/release-apk.sh 0.20.0 APK`, news). No config change on any node.

## Unreleased — 2026-11-26 — M12 (app 0.14.0)

- `backup.proto`: `BackupConversation.muted = 9`, `BackupSnapshot.news_muted = 14` (D146).
- No node code change; nodes stay on 0.13.0 and never learn which chats are muted.

## 0.13.0 — 2026-11-26 — M11 location sharing

- Proto `DataMessage.location`, `Content.location_update`; nodes see ordinary envelopes (D140).
- Phone RPC `tiles.get`: members only, z ≤ 14, 600/min, 4 slots per session (`RETRY_LATER`) (D141).
- LRU disk cache `<data_dir>/tiles`; HTTPS upstream (`[tiles] upstream`, TileJSON or template, 20/s, 32 in flight).
- Peer frames `PeerTileGet` / `PeerTile` for nodes without upstream (e.g. in Russia), never forwarded.
- `tiles=` in `status --line`, `otter_tiles_*` metrics, `deploy/tiles-upstream.sh`. No DB migration.

## 0.12.0 — 2026-11-26 — M10 video calls

- TURN `relay_kbps` 200 → 2000 (`deploy/turn-kbps.sh`); per-call bitrate logging (D125–D129).

## 0.11.0 — 2026-11-19 — M9.5 member privacy

- `directory.sync` / `directory.list` return only the caller's visible set with invite ancestry (D135).
- `directory.get` by id (≤ 256) and `directory.lookup` by exact username, 30/h and 200/day per account (D137).
- `DirectoryEntry.listed`; `LoginResponse.server_version` for members only.
- `otter-admin network code` (D139). No DB migration.

## 0.10.1 — 2026-11-18 — M9.4 operations hardening

- Disk floor with low / critical / full levels (D118).
- Per-IP connection, request and public-method limits; per-user write rate (D116).
- 256 MiB undelivered messages per author (D117).
- `status.json`, `otter-node status`, `/metrics` on loopback, health block in `status.sh` (D119).
- Sandboxed systemd units, `deploy/sandbox-setup.sh`, read-only `deploy/harden-check.sh` (D120).

## 0.10.0 — 2026-11-16 — M9.3 network-bound signatures, re-key, restore tunnel

- Record signature v2 bound to the network id; `manifest sign --sig-v1-until` (D109, D110).
- `REKEY` record and `otter-admin user rekey NAME --old` / `--new` for lost phones (D111).
- `NodeInfo.no_backups`, `otter-admin node set-no-backups`, backup handoff to other nodes (D113).
- Restore tunnel `<path>/tunnel?to=` over the peer session; TLS ends inside the target node (D114).
- Migration 0015.

## 0.9.3 — 2026-11-15 — M9.2 membership checked by every node

- Revocation and invite rights applied as state; TURN refuses revoked users, sessions closed (D99).
- Invite chain verified on registration and replication; `founding_members`; no invite secret on the wire (D100–D102).
- `otter-admin user list / revoke / invite-rights / found`.
- Restore attempts throttled per (account, source) (D105); blob limits reserved (D106); record budgets and compaction (D107).
- Call pushes 8 per sender per minute, none for future-dated envelopes (D108). Migrations 0011–0014.

## 0.9.2 — 2026-11-15

- Never starts a second dial to a peer while one is in flight (D133).
- Nodes in Russia are dialed from abroad instead of dialing out (D132).

## 0.9.1 — 2026-11-15 — M9.0b frozen peer links

- Replication ping 25 s / 60 s; a frozen session or handshake ranks the endpoint down (D130).
- `otter-admin node add-wss` / `remove-endpoint` for CDN-fronted WSS (D131).

## 0.9.0 — 2026-11-15 — M9.1 the phone trusts no node

- Signed `INSTALL` record, decoy backup metas, `PushToken.messages_off` / `withdrawn`, envelope events ≤ 768 KiB (D86–D98).

## 0.8.3 — 2026-11-15 — M9.0 hotfix

- 32-byte blob keys; APK directory serves regular files only; root never handles otter's files.
- Backups 0600 in a 0700 directory, 3 copies kept; connection log purged after 7 days (D82–D85).

## 0.8.1 — 2026-11-14

- TURN starts under systemd (AF_NETLINK allowed).
- Call pushes ignore online state and coalescing; session keep-alive; 12 TURN allocations per user.

## 0.8.0 — 2026-11-13 — M7 DPI transports, M8 audio calls

- Embedded Xray REALITY between nodes, `dial_out_only` nodes, ranked endpoint dialing, `reality-setup.sh` (D70–D75).
- Embedded Pion TURN v5 (UDP 3478 + TCP/TLS), short-lived credentials for members, quotas (D76–D81).
- TURN in new bundles, `turn-setup.sh`, firewall step, status column.

## 0.6.0 — 2026-11-13 — M6.5 Otter news

- `ANNOUNCEMENT` records signed by a news key from the manifest, replicated; `otter-admin announce`; push to all.
- Nodes serve the APK for in-app updates (D64–D69).

## Before 0.6.0 — 0.2.0 … 0.5.0, 2026-11-10 … 2026-11-12 — M0–M6

- M0: proto schemas, record validation, store and migrations, `otter-admin network init / manifest sign`.
- M1: gateway over WSS, auth, register by invite, directory, prekeys, mailbox.
- M1.5 / M1.6: DNS and node commands, `make release` with version stamping, deploy scripts, `add-node.sh`, `status.sh`, `upgrade-all.sh`.
- M2: replication between nodes, pinned TLS, janitor, `manifest publish`.
- M3–M6: group fan-out, blobs with peer pull, FCM push, password backups.
