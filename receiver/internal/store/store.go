package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

const (
	StatusDelivered = "delivered"
	StatusFailed    = "failed"
)

// Entry represents a single processed mail delivery audit record.
type Entry struct {
	ID        string `json:"id"`
	Channel   string `json:"channel"`
	Status    string `json:"status"`
	LatencyMS int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
	CreatedAt int64  `json:"created_at"`
}

// ChannelStats holds aggregate delivery counts per channel.
type ChannelStats struct {
	Delivered int64 `json:"delivered"`
	Failed    int64 `json:"failed"`
}

// Store wraps a WAL-mode pure-Go SQLite database at DATA_DIR/state.db.
type Store struct {
	db *sql.DB
}

// Open initializes DATA_DIR/state.db and ensures schema migrations exist.
func Open(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("store: mkdir %s: %w", dataDir, err)
	}
	dbPath := filepath.Join(dataDir, "state.db")
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open sqlite %s: %w", dbPath, err)
	}
	// SQLite handles concurrent readers well, while single writer pool avoids SQLITE_BUSY under -race.
	db.SetMaxOpenConns(1)

	const schema = `
CREATE TABLE IF NOT EXISTS deliveries (
	id TEXT PRIMARY KEY,
	channel TEXT NOT NULL,
	status TEXT NOT NULL,
	latency_ms INTEGER NOT NULL,
	error TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_deliveries_created_at ON deliveries(created_at DESC);
`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: init schema: %w", err)
	}
	return &Store{db: db}, nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// IsDelivered reports whether id has already been successfully delivered.
func (s *Store) IsDelivered(id string) (bool, error) {
	var status string
	err := s.db.QueryRow(`SELECT status FROM deliveries WHERE id = ?`, id).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: query delivery %s: %w", id, err)
	}
	return status == StatusDelivered, nil
}

// Record inserts or updates a delivery audit entry.
func (s *Store) Record(e Entry) error {
	if e.CreatedAt == 0 {
		e.CreatedAt = time.Now().UnixMilli()
	}
	_, err := s.db.Exec(
		`INSERT INTO deliveries (id, channel, status, latency_ms, error, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		   channel = excluded.channel,
		   status = excluded.status,
		   latency_ms = excluded.latency_ms,
		   error = excluded.error,
		   created_at = excluded.created_at`,
		e.ID, e.Channel, e.Status, e.LatencyMS, e.Error, e.CreatedAt,
	)
	if err != nil {
		return fmt.Errorf("store: record delivery %s: %w", e.ID, err)
	}
	return nil
}

// StatsByChannel returns delivered and failed counts grouped by channel.
func (s *Store) StatsByChannel() (map[string]ChannelStats, error) {
	rows, err := s.db.Query(`SELECT channel, status, COUNT(*) FROM deliveries GROUP BY channel, status`)
	if err != nil {
		return nil, fmt.Errorf("store: stats query: %w", err)
	}
	defer rows.Close()

	out := map[string]ChannelStats{
		"r2":         {},
		"imap":       {},
		"imap-plain": {},
	}
	for rows.Next() {
		var ch, status string
		var cnt int64
		if err := rows.Scan(&ch, &status, &cnt); err != nil {
			return nil, fmt.Errorf("store: stats scan: %w", err)
		}
		cs := out[ch]
		if status == StatusDelivered {
			cs.Delivered += cnt
		} else {
			cs.Failed += cnt
		}
		out[ch] = cs
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: stats rows: %w", err)
	}
	return out, nil
}

// Recent returns the latest limit delivery records ordered newest first.
func (s *Store) Recent(limit int) ([]Entry, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(
		`SELECT id, channel, status, latency_ms, error, created_at
		 FROM deliveries
		 ORDER BY created_at DESC
		 LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("store: recent query: %w", err)
	}
	defer rows.Close()

	var items []Entry
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.ID, &e.Channel, &e.Status, &e.LatencyMS, &e.Error, &e.CreatedAt); err != nil {
			return nil, fmt.Errorf("store: recent scan: %w", err)
		}
		items = append(items, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: recent rows: %w", err)
	}
	return items, nil
}

// CleanupOlderThan removes audit entries older than retentionDays.
func (s *Store) CleanupOlderThan(retentionDays int, now time.Time) (int64, error) {
	if retentionDays <= 0 {
		return 0, nil
	}
	cutoff := now.Add(-time.Duration(retentionDays) * 24 * time.Hour).UnixMilli()
	res, err := s.db.Exec(`DELETE FROM deliveries WHERE created_at < ?`, cutoff)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup older than %d days: %w", retentionDays, err)
	}
	return res.RowsAffected()
}
