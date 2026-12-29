package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"atreyu/internal/db"

	"github.com/jackc/pgx/v5"
)

const (
	SessionCookieName    = "atreyu_session"
	CSRFHeaderName       = "X-CSRF-Token"
	bootstrapLockID      int64 = 0x41545245595503
	defaultSessionTTL          = 12 * time.Hour
)

var (
	ErrAlreadyBootstrapped = errors.New("instance is already bootstrapped")
	ErrInvalidBootstrapTok = errors.New("invalid bootstrap token")
	ErrInvalidCredentials  = errors.New("invalid username or password")
	ErrUnauthorized        = errors.New("unauthorized")
	ErrCSRFInvalid         = errors.New("CSRF token missing or invalid")
	ErrForbiddenRole       = errors.New("insufficient role privileges")
)

type ctxKey int

const principalCtxKey ctxKey = 1

// Principal represents the authenticated operator attached to request context.
type Principal struct {
	UserID        string `json:"user_id"`
	Username      string `json:"username"`
	Role          string `json:"role"`
	SessionID     string `json:"session_id"`
	CSRFTokenHash string `json:"-"`
	ViaCookie     bool   `json:"-"`
}

// IssuedSession contains newly generated tokens returned upon login.
type IssuedSession struct {
	Principal    Principal `json:"principal"`
	SessionToken string    `json:"session_token"`
	CSRFToken    string    `json:"csrf_token"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// Service coordinates bootstrap locking, Argon2id login, session hashing, and RBAC.
type Service struct {
	store          *db.Store
	bootstrapToken string
	basicUser      string
	basicPass      string
}

// NewService constructs the Phase 1 Auth Service.
func NewService(store *db.Store, bootstrapToken, basicUser, basicPass string) *Service {
	return &Service{
		store:          store,
		bootstrapToken: bootstrapToken,
		basicUser:      basicUser,
		basicPass:      basicPass,
	}
}

// IsBootstrapped reports whether the initial administrator has already been created.
func (s *Service) IsBootstrapped(ctx context.Context) (bool, error) {
	var userCount int
	if err := s.store.Pool.QueryRow(ctx, "SELECT COUNT(*) FROM users").Scan(&userCount); err != nil {
		return false, err
	}
	return userCount > 0, nil
}

// BootstrapFirstAdmin atomically locks PostgreSQL, verifies the one-time setup token,
// creates the initial admin + default workspace + sovereign .mil/.gov/.edu deny rules,
// and permanently seals the bootstrap gate (eliminating CVE-2026-140422).
func (s *Service) BootstrapFirstAdmin(ctx context.Context, providedToken, username, password, clientIP string) (string, error) {
	username = strings.TrimSpace(username)
	if len(username) < 3 || len(username) > 64 {
		return "", errors.New("username must be between 3 and 64 characters")
	}

	tx, err := s.store.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", bootstrapLockID); err != nil {
		return "", err
	}

	// 1. Check both system_settings seal AND users table count inside the lock.
	var userCount, flagCount int
	if err := tx.QueryRow(ctx, "SELECT COUNT(*) FROM users").Scan(&userCount); err != nil {
		return "", err
	}
	if err := tx.QueryRow(ctx, "SELECT COUNT(*) FROM system_settings WHERE setting_key = 'instance_bootstrapped'").Scan(&flagCount); err != nil {
		return "", err
	}
	if userCount > 0 || flagCount > 0 {
		// Commit an immutable audit alert recording the blocked replay attempt!
		_ = tx.Rollback(ctx)
		_, _ = s.store.AppendAudit(ctx, db.AuditEntry{
			Action:     "BOOTSTRAP_REPLAY_BLOCKED",
			TargetType: "system",
			TargetID:   "bootstrap",
			IPAddress:  clientIP,
			Metadata:   map[string]any{"attempted_username": username},
		})
		return "", ErrAlreadyBootstrapped
	}

	// 2. Constant-time verify ATREYU_BOOTSTRAP_TOKEN.
	if subtle.ConstantTimeCompare([]byte(providedToken), []byte(s.bootstrapToken)) != 1 {
		_ = tx.Rollback(ctx)
		_, _ = s.store.AppendAudit(ctx, db.AuditEntry{
			Action:     "BOOTSTRAP_INVALID_TOKEN",
			TargetType: "system",
			TargetID:   "bootstrap",
			IPAddress:  clientIP,
			Metadata:   map[string]any{"attempted_username": username},
		})
		return "", ErrInvalidBootstrapTok
	}

	// 3. Compute Argon2id password hash & insert admin user.
	pwHash, err := HashPassword(password)
	if err != nil {
		return "", err
	}

	var adminID string
	err = tx.QueryRow(ctx, `
		INSERT INTO users (username, password_hash, role)
		VALUES ($1, $2, 'admin')
		RETURNING id::text
	`, username, pwHash).Scan(&adminID)
	if err != nil {
		return "", fmt.Errorf("auth: insert admin: %w", err)
	}

	// 4. Provision Default Workspace + US Sovereign Blocklist Guardrails (.mil, .gov, .edu)
	var wsID string
	err = tx.QueryRow(ctx, `
		INSERT INTO workspaces (name, description, created_by)
		VALUES ('Default Operations', 'Primary Atreyu workspace with US sovereign guardrails', $1)
		RETURNING id::text
	`, adminID).Scan(&wsID)
	if err != nil {
		return "", fmt.Errorf("auth: seed workspace: %w", err)
	}

	for _, tld := range []string{"*.mil", "*.gov", "*.edu"} {
		_, err = tx.Exec(ctx, `
			INSERT INTO scope_rules (workspace_id, rule_effect, target_kind, pattern, notes)
			VALUES ($1, 'deny', 'wildcard', $2, 'Default US sovereign TLD safeguard')
		`, wsID, tld)
		if err != nil {
			return "", err
		}
	}

	// 5. Permanently seal system_settings bootstrap flag & append hash-chained audit entry.
	_, err = tx.Exec(ctx, `
		INSERT INTO system_settings (setting_key, value_json)
		VALUES ('instance_bootstrapped', jsonb_build_object('bootstrapped', true, 'admin_id', $1::text))
	`, adminID)
	if err != nil {
		return "", err
	}

	if _, err := db.AppendAuditTx(ctx, tx, db.AuditEntry{
		ActorUserID: &adminID,
		Action:      "INSTANCE_BOOTSTRAPPED",
		TargetType:  "user",
		TargetID:    adminID,
		IPAddress:   clientIP,
		Metadata:    map[string]any{"username": username, "default_workspace_id": wsID},
	}); err != nil {
		return "", err
	}

	return adminID, tx.Commit(ctx)
}

// Login authenticates an active user via Argon2id and creates a hashed DB session.
func (s *Service) Login(ctx context.Context, username, password, clientIP, userAgent string) (*IssuedSession, error) {
	var userID, pwHash, role string
	var isActive bool

	err := s.store.Pool.QueryRow(ctx, `
		SELECT id::text, password_hash, role, is_active
		FROM users
		WHERE username = $1
	`, strings.TrimSpace(username)).Scan(&userID, &pwHash, &role, &isActive)
	if err != nil {
		_, _ = s.store.AppendAudit(ctx, db.AuditEntry{
			Action:     "AUTH_LOGIN_FAILED",
			TargetType: "user",
			TargetID:   username,
			IPAddress:  clientIP,
			Metadata:   map[string]any{"reason": "unknown_user"},
		})
		return nil, ErrInvalidCredentials
	}

	ok, verifyErr := VerifyPassword(password, pwHash)
	if verifyErr != nil || !ok || !isActive {
		_, _ = s.store.AppendAudit(ctx, db.AuditEntry{
			ActorUserID: &userID,
			Action:      "AUTH_LOGIN_FAILED",
			TargetType:  "user",
			TargetID:    userID,
			IPAddress:   clientIP,
			Metadata:    map[string]any{"is_active": isActive},
		})
		return nil, ErrInvalidCredentials
	}

	rawTok, err := randomHex(32)
	if err != nil {
		return nil, err
	}
	rawCSRF, err := randomHex(32)
	if err != nil {
		return nil, err
	}

	tokHash := sha256Hex(rawTok)
	csrfHash := sha256Hex(rawCSRF)
	expiresAt := time.Now().UTC().Add(defaultSessionTTL)

	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var sessionID string
	err = tx.QueryRow(ctx, `
		INSERT INTO sessions (user_id, token_hash, csrf_token_hash, ip_address, user_agent, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id::text
	`, userID, tokHash, csrfHash, clientIP, userAgent, expiresAt).Scan(&sessionID)
	if err != nil {
		return nil, err
	}

	_, _ = tx.Exec(ctx, "UPDATE users SET last_login_at = NOW(), updated_at = NOW() WHERE id = $1", userID)

	if _, err := db.AppendAuditTx(ctx, tx, db.AuditEntry{
		ActorUserID: &userID,
		Action:      "AUTH_LOGIN_SUCCESS",
		TargetType:  "session",
		TargetID:    sessionID,
		IPAddress:   clientIP,
		Metadata:    map[string]any{"role": role},
	}); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	return &IssuedSession{
		Principal: Principal{
			UserID:        userID,
			Username:      strings.TrimSpace(username),
			Role:          role,
			SessionID:     sessionID,
			CSRFTokenHash: csrfHash,
		},
		SessionToken: rawTok,
		CSRFToken:    rawCSRF,
		ExpiresAt:    expiresAt,
	}, nil
}

// Logout revokes the active session immediately and records an audit event.
func (s *Service) Logout(ctx context.Context, p Principal, clientIP string) error {
	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	_, err = tx.Exec(ctx, "UPDATE sessions SET revoked_at = NOW() WHERE id = $1", p.SessionID)
	if err != nil {
		return err
	}
	uid := p.UserID
	if _, err := db.AppendAuditTx(ctx, tx, db.AuditEntry{
		ActorUserID: &uid,
		Action:      "AUTH_LOGOUT",
		TargetType:  "session",
		TargetID:    p.SessionID,
		IPAddress:   clientIP,
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// AuthenticateRequest validates either Bearer token OR HttpOnly cookie (+ CSRF on mutations).
func (s *Service) AuthenticateRequest(r *http.Request) (*Principal, error) {
	var rawTok string
	viaCookie := false

	if authz := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(authz, "Bearer ") {
		rawTok = strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
	} else if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
		rawTok = c.Value
		viaCookie = true
	}

	if rawTok == "" {
		return nil, ErrUnauthorized
	}

	var p Principal
	err := s.store.Pool.QueryRow(r.Context(), `
		SELECT u.id::text, u.username, u.role, s.id::text, s.csrf_token_hash
		FROM sessions s
		JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = $1
		  AND s.revoked_at IS NULL
		  AND s.expires_at > NOW()
		  AND u.is_active = TRUE
	`, sha256Hex(rawTok)).Scan(&p.UserID, &p.Username, &p.Role, &p.SessionID, &p.CSRFTokenHash)
	if err != nil {
		return nil, ErrUnauthorized
	}
	p.ViaCookie = viaCookie

	// Enforce CSRF token on state-changing HTTP verbs when using browser cookies.
	if viaCookie && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
		providedCSRF := strings.TrimSpace(r.Header.Get(CSRFHeaderName))
		if providedCSRF == "" {
			return nil, ErrCSRFInvalid
		}
		computedHash := sha256Hex(providedCSRF)
		if subtle.ConstantTimeCompare([]byte(computedHash), []byte(p.CSRFTokenHash)) != 1 {
			return nil, ErrCSRFInvalid
		}
	}

	return &p, nil
}

// RequireRole wraps an http.HandlerFunc in fail-closed authentication + RBAC hierarchy.
func (s *Service) RequireRole(minRole string, next func(http.ResponseWriter, *http.Request, Principal)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.AuthenticateRequest(r)
		if err != nil {
			status := http.StatusUnauthorized
			if errors.Is(err, ErrCSRFInvalid) {
				status = http.StatusForbidden
			}
			writeAuthError(w, status, err.Error())
			return
		}
		if roleRank(p.Role) < roleRank(minRole) {
			writeAuthError(w, http.StatusForbidden, ErrForbiddenRole.Error())
			return
		}
		ctx := context.WithValue(r.Context(), principalCtxKey, *p)
		next(w, r.WithContext(ctx), *p)
	}
}

// BasicAuthPerimeter enforces an optional outer HTTP Basic Auth gate if configured.
func (s *Service) BasicAuthPerimeter(next http.Handler) http.Handler {
	if s.basicUser == "" || s.basicPass == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		uMatch := subtle.ConstantTimeCompare([]byte(u), []byte(s.basicUser)) == 1
		pMatch := subtle.ConstantTimeCompare([]byte(p), []byte(s.basicPass)) == 1
		if !ok || !uMatch || !pMatch {
			w.Header().Set("WWW-Authenticate", `Basic realm="Atreyu Perimeter"`)
			writeAuthError(w, http.StatusUnauthorized, "perimeter basic authentication required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func roleRank(role string) int {
	switch role {
	case "admin":
		return 3
	case "operator":
		return 2
	case "viewer":
		return 1
	default:
		return 0
	}
}

func randomHex(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func writeAuthError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = fmt.Fprintf(w, `{"error":%q}`, msg)
}


// ChangePassword verifies currentPassword via Argon2id, updates the user's
// password_hash, revokes all other sessions for that user, and logs an audit event.
func (s *Service) ChangePassword(ctx context.Context, p Principal, currentPassword, newPassword, clientIP string) error {
	var existingHash string
	err := s.store.Pool.QueryRow(
		ctx,
		`SELECT password_hash FROM users WHERE id = $1 AND is_active = TRUE`,
		p.UserID,
	).Scan(&existingHash)
	if err != nil {
		return ErrUnauthorized
	}

	ok, err := VerifyPassword(currentPassword, existingHash)
	if err != nil || !ok {
		uid := p.UserID
		_, _ = s.store.AppendAudit(ctx, db.AuditEntry{
			ActorUserID: &uid,
			Action:      "AUTH_PASSWORD_CHANGE_FAILED",
			TargetType:  "user",
			TargetID:    p.UserID,
			IPAddress:   clientIP,
		})
		return ErrInvalidCredentials
	}

	newHash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}

	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	_, err = tx.Exec(
		ctx,
		`UPDATE users SET password_hash = $2, updated_at = NOW() WHERE id = $1`,
		p.UserID,
		newHash,
	)
	if err != nil {
		return err
	}

	// Revoke all other active sessions for this user while keeping current session active
	_, _ = tx.Exec(
		ctx,
		`UPDATE sessions SET revoked_at = NOW() WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL`,
		p.UserID,
		p.SessionID,
	)

	uid := p.UserID
	if _, err := db.AppendAuditTx(ctx, tx, db.AuditEntry{
		ActorUserID: &uid,
		Action:      "AUTH_PASSWORD_CHANGED",
		TargetType:  "user",
		TargetID:    p.UserID,
		IPAddress:   clientIP,
	}); err != nil {
		return err
	}

	return tx.Commit(ctx)
}
