package db

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	auditGenesisAnchor      = "GENESIS_ATREYU_AUDIT_CHAIN_V1"
	auditChainAdvisoryLock  int64 = 0x41545245595502 // Serializes hash-chain appends
)

// AuditEntry represents an input security event to be hash-chained into audit_logs.
type AuditEntry struct {
	ActorUserID *string
	Action      string
	TargetType  string
	TargetID    string
	IPAddress   string
	Metadata    map[string]any
}

// AuditVerificationReport describes the cryptographic state of the entire ledger.
type AuditVerificationReport struct {
	Valid          bool   `json:"valid"`
	CheckedEntries int    `json:"checked_entries"`
	HeadHash       string `json:"head_hash"`
	BrokenAtSeq    int64  `json:"broken_at_seq,omitempty"`
}

// AppendAuditTx appends a hash-chained security record inside an existing pgx.Tx.
func AppendAuditTx(ctx context.Context, tx pgx.Tx, entry AuditEntry) (string, error) {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", auditChainAdvisoryLock); err != nil {
		return "", fmt.Errorf("audit: acquire chain lock: %w", err)
	}

	prevHash := auditGenesisAnchor
	err := tx.QueryRow(ctx, "SELECT entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1").Scan(&prevHash)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("audit: query head hash: %w", err)
	}

	metaMap := entry.Metadata
	if metaMap == nil {
		metaMap = map[string]any{}
	}
	metaBytes, err := json.Marshal(metaMap)
	if err != nil {
		return "", fmt.Errorf("audit: marshal metadata: %w", err)
	}

	createdAt := time.Now().UTC().Truncate(time.Microsecond)
	actorStr := ""
	if entry.ActorUserID != nil {
		actorStr = *entry.ActorUserID
	}

	entryHash := computeAuditHash(
		prevHash,
		createdAt,
		actorStr,
		entry.Action,
		entry.TargetType,
		entry.TargetID,
		entry.IPAddress,
		metaBytes,
	)

	_, err = tx.Exec(ctx, `
		INSERT INTO audit_logs (
			prev_hash, entry_hash, actor_user_id, action,
			target_type, target_id, ip_address, metadata_json, created_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`, prevHash, entryHash, entry.ActorUserID, entry.Action,
		entry.TargetType, entry.TargetID, entry.IPAddress, metaBytes, createdAt)
	if err != nil {
		return "", fmt.Errorf("audit: insert row: %w", err)
	}

	return entryHash, nil
}

// AppendAudit commits a standalone hash-chained event using the connection pool.
func (s *Store) AppendAudit(ctx context.Context, entry AuditEntry) (string, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	h, err := AppendAuditTx(ctx, tx, entry)
	if err != nil {
		return "", err
	}
	return h, tx.Commit(ctx)
}

// VerifyAuditChain walks every record from seq 1 to head and verifies both
// prev_hash linkage and deterministic SHA-256 payload integrity.
func (s *Store) VerifyAuditChain(ctx context.Context) (AuditVerificationReport, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT seq, prev_hash, entry_hash, COALESCE(actor_user_id::text, ''),
		       action, target_type, target_id, ip_address, metadata_json::text, created_at
		FROM audit_logs
		ORDER BY seq ASC
	`)
	if err != nil {
		return AuditVerificationReport{}, fmt.Errorf("audit: query chain: %w", err)
	}
	defer rows.Close()

	expectedPrev := auditGenesisAnchor
	count := 0

	for rows.Next() {
		var (
			seq                                                int64
			prevHash, entryHash, actor, action, tType, tID, ip string
			metaText                                           string
			createdAt                                          time.Time
		)
		if err := rows.Scan(&seq, &prevHash, &entryHash, &actor, &action, &tType, &tID, &ip, &metaText, &createdAt); err != nil {
			return AuditVerificationReport{}, err
		}

		// Canonicalize JSONB output via json.Marshal(map[string]any) to match insertion bytes
		var canonicalMap map[string]any
		if err := json.Unmarshal([]byte(metaText), &canonicalMap); err != nil {
			return AuditVerificationReport{Valid: false, CheckedEntries: count, BrokenAtSeq: seq}, nil
		}
		canonicalMeta, err := json.Marshal(canonicalMap)
		if err != nil {
			return AuditVerificationReport{Valid: false, CheckedEntries: count, BrokenAtSeq: seq}, nil
		}

		recomputed := computeAuditHash(
			prevHash,
			createdAt.UTC().Truncate(time.Microsecond),
			actor, action, tType, tID, ip, canonicalMeta,
		)

		if prevHash != expectedPrev || recomputed != entryHash {
			return AuditVerificationReport{
				Valid:          false,
				CheckedEntries: count,
				HeadHash:       expectedPrev,
				BrokenAtSeq:    seq,
			}, nil
		}

		expectedPrev = entryHash
		count++
	}

	return AuditVerificationReport{
		Valid:          true,
		CheckedEntries: count,
		HeadHash:       expectedPrev,
	}, rows.Err()
}

func computeAuditHash(prevHash string, ts time.Time, actor, action, tType, tID, ip string, canonicalMeta []byte) string {
	metaSum := sha256.Sum256(canonicalMeta)
	payload := fmt.Sprintf(
		"%s|%d|%s|%s|%s|%s|%s|%s",
		prevHash,
		ts.UnixMicro(),
		actor,
		action,
		tType,
		tID,
		ip,
		hex.EncodeToString(metaSum[:]),
	)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}
