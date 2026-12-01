package store

import "context"

// FirstSeen returns, per account (raw user id as string key), when this node first accepted its directory entry
// (the node's own clock, ms). Accounts that existed before migration 0016 have no entry.
func (s *Store) FirstSeen(ctx context.Context) (map[string]int64, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT user_id, first_seen_ms FROM first_seen`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var u []byte
		var ms int64
		if err := rows.Scan(&u, &ms); err != nil {
			return nil, err
		}
		out[string(u)] = ms
	}
	return out, rows.Err()
}
