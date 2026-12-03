package store

import (
	"context"
	"database/sql"

	pb "ottermsg/server/internal/proto/otterv1"
)

// AppVersionMaxAgeMs: an account's last reported app version counts for this long; the janitor then deletes it (D165).
const AppVersionMaxAgeMs = int64(30 * 24 * 60 * 60 * 1000)

// AppVersionCount: how many accounts last logged in with this client kind and version (0 = unknown). Counts only:
// nothing here names an account.
type AppVersionCount struct {
	Client  pb.ClientKind
	Version uint32
	N       int
}

// normClient: apps that send no client kind are old phones.
func normClient(c pb.ClientKind) pb.ClientKind {
	if c == pb.ClientKind_DESKTOP {
		return c
	}
	return pb.ClientKind_PHONE
}

// RecordAppVersion remembers the client kind and version an account logged in with (one row per account).
func (s *Store) RecordAppVersion(ctx context.Context, user []byte, client pb.ClientKind, version uint32, now int64) error {
	return s.write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO app_versions(user_id, client, version, seen_ms) VALUES(?,?,?,?)
			ON CONFLICT(user_id) DO UPDATE SET client=excluded.client, version=excluded.version, seen_ms=excluded.seen_ms`,
			user, int32(normClient(client)), int64(version), now)
		return err
	})
}

// AppVersionCounts groups the rows seen within 30 days: phone before desktop, newest version first, unknown last.
func (s *Store) AppVersionCounts(ctx context.Context, now int64) ([]AppVersionCount, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT client, version, COUNT(*) FROM app_versions WHERE seen_ms >= ?
		GROUP BY client, version ORDER BY client, version DESC`, now-AppVersionMaxAgeMs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AppVersionCount
	for rows.Next() {
		var c int32
		var v int64
		var n int
		if err := rows.Scan(&c, &v, &n); err != nil {
			return nil, err
		}
		out = append(out, AppVersionCount{Client: pb.ClientKind(c), Version: uint32(v), N: n})
	}
	return out, rows.Err()
}
