// Package db manages Atreyu's PostgreSQL 16 connection pool, advisory-locked
// embedded schema migrations, and tamper-evident audit ledger operations.
package db

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

const migrationAdvisoryLockID int64 = 0x41545245595501 // "ATREYU\x01"

// Store wraps the PostgreSQL 16 connection pool.
type Store struct {
	Pool *pgxpool.Pool
}

// SchemaHealth summarizes verified database readiness for telemetry endpoints.
type SchemaHealth struct {
	Connected            bool `json:"connected"`
	DomainTablesVerified int  `json:"domain_tables_verified"`
	MigrationsApplied    int  `json:"migrations_applied"`
}

// Connect establishes a bounded pgxpool and runs embedded SQL migrations atomically.
func Connect(ctx context.Context, dsn string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("db: parse DSN: %w", err)
	}
	cfg.MaxConns = 20
	cfg.MinConns = 2
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.MaxConnIdleTime = 5 * time.Minute

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("db: create pool: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("db: ping postgres: %w", err)
	}

	s := &Store{Pool: pool}
	if err := s.runMigrations(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

// Close releases all pooled PostgreSQL connections.
func (s *Store) Close() {
	if s != nil && s.Pool != nil {
		s.Pool.Close()
	}
}

// runMigrations applies embedded migrations/*.sql inside an advisory-locked transaction
// and verifies SHA-256 checksums of previously applied migration files.
func (s *Store) runMigrations(ctx context.Context) error {
	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return fmt.Errorf("db: read embedded migrations: %w", err)
	}

	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)

	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("db: begin migration tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", migrationAdvisoryLockID); err != nil {
		return fmt.Errorf("db: acquire migration lock: %w", err)
	}

	_, err = tx.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			filename   TEXT PRIMARY KEY,
			sha256_hex TEXT NOT NULL,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`)
	if err != nil {
		return fmt.Errorf("db: ensure schema_migrations: %w", err)
	}

	for _, name := range files {
		raw, err := migrationFS.ReadFile("migrations/" + name)
		if err != nil {
			return fmt.Errorf("db: read %s: %w", name, err)
		}
		sum := sha256.Sum256(raw)
		checksum := hex.EncodeToString(sum[:])

		var existingHash string
		err = tx.QueryRow(ctx, "SELECT sha256_hex FROM schema_migrations WHERE filename = $1", name).Scan(&existingHash)
		if err == nil {
			if existingHash != checksum {
				return fmt.Errorf("db: TAMPER DETECTED — migration %s checksum mismatch (db=%s, binary=%s)", name, existingHash, checksum)
			}
			continue
		}

		if _, err := tx.Exec(ctx, string(raw)); err != nil {
			return fmt.Errorf("db: execute migration %s: %w", name, err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations (filename, sha256_hex) VALUES ($1, $2)", name, checksum); err != nil {
			return fmt.Errorf("db: record migration %s: %w", name, err)
		}
	}

	return tx.Commit(ctx)
}

// InspectHealth verifies live connectivity and counts deployed domain tables.
func (s *Store) InspectHealth(ctx context.Context) SchemaHealth {
	var domainTables, migrations int
	err1 := s.Pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM information_schema.tables
		WHERE table_schema = 'public'
		  AND table_type = 'BASE TABLE'
		  AND table_name <> 'schema_migrations'
	`).Scan(&domainTables)
	err2 := s.Pool.QueryRow(ctx, "SELECT COUNT(*) FROM schema_migrations").Scan(&migrations)

	return SchemaHealth{
		Connected:            err1 == nil && err2 == nil,
		DomainTablesVerified: domainTables,
		MigrationsApplied:    migrations,
	}
}
