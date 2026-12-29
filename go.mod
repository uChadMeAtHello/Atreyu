// =============================================================================
// PROJECT ATREYU — CLEAN-ROOM US-ORIGIN MODULE MANIFEST (PHASE 1)
// =============================================================================
// Vetted US Dependencies Only:
//   - github.com/jackc/pgx/v5 : Pure-Go PostgreSQL 16 driver (MIT, US)
//   - golang.org/x/crypto     : Official Go Team Argon2id & HKDF (BSD, Google US)
// =============================================================================
module atreyu

go 1.23

require (
	github.com/jackc/pgx/v5 v5.7.2
	golang.org/x/crypto v0.32.0
)
