-- M17 (D163, D169): the newest PREKEYS record (created_ms, then the larger record key) keeps the signed/Kyber prekey
-- rows; first_seen: the node's own clock at its first acceptance of an account's directory entry (no backfill);
-- app_versions: the last client version each account reported.
ALTER TABLE prekeys ADD COLUMN created_ms INTEGER NOT NULL DEFAULT 0;
ALTER TABLE prekeys ADD COLUMN record_key BLOB; -- tie-break of equal created_ms (larger key wins)
CREATE TABLE first_seen(user_id BLOB PRIMARY KEY, first_seen_ms INTEGER NOT NULL);
CREATE TABLE app_versions(user_id BLOB PRIMARY KEY, client INTEGER NOT NULL, version INTEGER NOT NULL, seen_ms INTEGER NOT NULL);
