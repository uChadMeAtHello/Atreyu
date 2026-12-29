package llm

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"time"

	"atreyu/internal/crypto"
	"atreyu/internal/db"
)

const (
	profileKeyPurpose       = "llm_profiles.api_key"
	circuitFailureThreshold = 3
	circuitCooldownDuration = 60 * time.Second
)

type breakerStatus struct {
	failures  int
	openUntil time.Time
}

// DispatchFunc allows deterministic mock injection during unit tests while
// defaulting to the live SSRF-hardened Dispatch implementation in production.
type DispatchFunc func(ctx context.Context, profile ProfileConfig, req CompletionRequest) (*CompletionResponse, error)

// Gateway manages encrypted LLM profiles, circuit-breaker failover, budget checks,
// and scrubbed transcript recording.
type Gateway struct {
	store          *db.Store
	cipher         *crypto.EnvelopeCipher
	budget         *BudgetGovernor
	maxIntentTurns int
	dispatchFn     DispatchFunc

	mu       sync.Mutex
	breakers map[string]breakerStatus
}

// NewGateway constructs a production Universal LLM Gateway.
func NewGateway(store *db.Store, cipher *crypto.EnvelopeCipher, maxIntentTurns int) *Gateway {
	gw := &Gateway{
		store:          store,
		cipher:         cipher,
		budget:         NewBudgetGovernor(store),
		maxIntentTurns: maxIntentTurns,
		breakers:       make(map[string]breakerStatus),
	}
	gw.dispatchFn = gw.liveDispatch
	return gw
}

func (g *Gateway) liveDispatch(ctx context.Context, profile ProfileConfig, req CompletionRequest) (*CompletionResponse, error) {
	client, err := NewHardenedHTTPClient(profile.BaseURL, profile.AllowPinnedLocalHost, 90*time.Second)
	if err != nil {
		return nil, err
	}
	return Dispatch(ctx, client, profile, req)
}

// CreateProfile validates SSRF constraints, seals the API key under AES-256-GCM + Row AAD,
// and stores the profile in PostgreSQL.
func (g *Gateway) CreateProfile(ctx context.Context, in ProfileConfig) (ProfileConfig, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.ModelID = strings.TrimSpace(in.ModelID)
	in.BaseURL = strings.TrimSpace(in.BaseURL)
	if in.Name == "" || in.ModelID == "" {
		return ProfileConfig{}, errors.New("name and model_id are required")
	}
	if !ValidProvider(in.Provider) {
		return ProfileConfig{}, fmt.Errorf("unsupported provider %q", in.Provider)
	}
	if in.RoleAssignment == "" {
		in.RoleAssignment = "any"
	}
	if in.Priority <= 0 {
		in.Priority = 100
	}

	// Up-front SSRF policy validation before persisting to DB.
	if _, err := ValidateBaseURL(in.BaseURL, in.AllowPinnedLocalHost); err != nil {
		return ProfileConfig{}, err
	}

	tx, err := g.store.Pool.Begin(ctx)
	if err != nil {
		return ProfileConfig{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var id string
	var createdAt time.Time
	err = tx.QueryRow(ctx, `
		INSERT INTO llm_profiles (
			name, provider, model_id, base_url, allow_pinned_local_host,
			api_key_enc, role_assignment, priority, is_enabled
		) VALUES ($1, $2, $3, $4, $5, '', $6, $7, $8)
		RETURNING id::text, created_at
	`, in.Name, string(in.Provider), in.ModelID, in.BaseURL, in.AllowPinnedLocalHost,
		in.RoleAssignment, in.Priority, in.IsEnabled).Scan(&id, &createdAt)
	if err != nil {
		return ProfileConfig{}, fmt.Errorf("insert profile: %w", err)
	}

	if strings.TrimSpace(in.APIKeyPlain) != "" {
		sealed, err := g.cipher.Encrypt(profileKeyPurpose, id, []byte(strings.TrimSpace(in.APIKeyPlain)))
		if err != nil {
			return ProfileConfig{}, err
		}
		if _, err := tx.Exec(ctx, "UPDATE llm_profiles SET api_key_enc = $2 WHERE id = $1", id, sealed); err != nil {
			return ProfileConfig{}, err
		}
		in.HasAPIKey = true
	}

	if err := tx.Commit(ctx); err != nil {
		return ProfileConfig{}, err
	}

	in.ID = id
	in.APIKeyPlain = ""
	in.CreatedAt = createdAt
	return in, nil
}

// ListProfiles returns all configured profiles with API keys stripped and circuit status attached.
func (g *Gateway) ListProfiles(ctx context.Context) ([]map[string]any, error) {
	rows, err := g.store.Pool.Query(ctx, `
		SELECT id::text, name, provider, model_id, base_url, allow_pinned_local_host,
		       (api_key_enc <> '') AS has_key, role_assignment, priority, is_enabled, created_at
		FROM llm_profiles
		ORDER BY priority ASC, created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []map[string]any
	for rows.Next() {
		var (
			id, name, prov, model, base, role string
			allowLocal, hasKey, enabled       bool
			prio                              int
			created                           time.Time
		)
		if err := rows.Scan(&id, &name, &prov, &model, &base, &allowLocal, &hasKey, &role, &prio, &enabled, &created); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{
			"id":                      id,
			"name":                    name,
			"provider":                prov,
			"model_id":                model,
			"base_url":                base,
			"allow_pinned_local_host": allowLocal,
			"has_api_key":             hasKey,
			"role_assignment":         role,
			"priority":                prio,
			"is_enabled":              enabled,
			"circuit_open":            g.isCircuitOpen(id),
			"created_at":              created.UTC().Format(time.RFC3339),
		})
	}
	return out, rows.Err()
}

// DeleteProfile deletes an LLM profile by UUID.
func (g *Gateway) DeleteProfile(ctx context.Context, profileID string) error {
	tag, err := g.store.Pool.Exec(ctx, "DELETE FROM llm_profiles WHERE id = $1", profileID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("profile not found")
	}
	return nil
}

// ProbeProfile tests connectivity, SSRF policy, and credentials for a single profile
// using a minimal 1-turn completion (never relying on /models endpoints).
func (g *Gateway) ProbeProfile(ctx context.Context, profileID string) (*CompletionResponse, error) {
	prof, err := g.loadDecryptedProfileByID(ctx, profileID)
	if err != nil {
		return nil, err
	}
	probeCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	return g.dispatchFn(probeCtx, prof, CompletionRequest{
		AgentRole: "probe",
		MaxTokens: 16,
		Messages: []Message{
			{Role: RoleUser, Content: "Reply with the single word READY."},
		},
	})
}

// Complete executes an agent LLM turn across ordered candidate profiles with budget
// enforcement, retry/empty-reply protection, circuit breaking, and scrubbed logging.
func (g *Gateway) Complete(ctx context.Context, req CompletionRequest) (*CompletionResponse, BudgetState, error) {
	budgetState, err := g.budget.CheckGate(ctx, req.OperationID, req.WorkerRunID, g.maxIntentTurns)
	if err != nil {
		return nil, budgetState, err
	}

	candidates, err := g.loadOrderedCandidates(ctx, req.AgentRole)
	if err != nil {
		return nil, budgetState, err
	}
	if len(candidates) == 0 {
		return nil, budgetState, errors.New("no enabled LLM profiles configured for role " + req.AgentRole)
	}

	return g.completeWithCandidates(ctx, candidates, req, budgetState)
}

func (g *Gateway) completeWithCandidates(
	ctx context.Context,
	candidates []ProfileConfig,
	req CompletionRequest,
	budgetState BudgetState,
) (*CompletionResponse, BudgetState, error) {
	var errs []string

	for _, prof := range candidates {
		if g.isCircuitOpen(prof.ID) {
			errs = append(errs, fmt.Sprintf("%s: circuit_open", prof.Name))
			continue
		}

		resp, callErr := g.tryProfileWithRetries(ctx, prof, req)
		if callErr == nil {
			g.recordSuccess(prof.ID)
			if g.store != nil {
				_ = g.budget.RecordConsumption(ctx, req.OperationID, req.WorkerRunID, resp.Usage.TotalTokens)
				g.recordTranscript(ctx, prof, req, resp)
			}
			return resp, budgetState, nil
		}

		g.recordFailure(prof.ID)
		errs = append(errs, fmt.Sprintf("%s: %s", prof.Name, ScrubString(callErr.Error(), prof.APIKeyPlain)))
	}

	return nil, budgetState, fmt.Errorf("all LLM profiles failed (%s)", strings.Join(errs, "; "))
}

func (g *Gateway) tryProfileWithRetries(ctx context.Context, prof ProfileConfig, req CompletionRequest) (*CompletionResponse, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			jitter := time.Duration(150+rand.IntN(250)) * time.Millisecond
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(jitter):
			}
		}

		resp, err := g.dispatchFn(ctx, prof, req)
		if err != nil {
			lastErr = err
			var provErr *ProviderError
			if errors.As(err, &provErr) && !provErr.Retryable() {
				return nil, err // Fail immediately on 400/401/403
			}
			continue
		}

		// Empty-reply protection: retry once if both content and tool_calls are empty.
		if strings.TrimSpace(resp.Content) == "" && len(resp.ToolCalls) == 0 {
			lastErr = errors.New("provider returned empty content and zero tool calls")
			continue
		}
		return resp, nil
	}
	return nil, lastErr
}

func (g *Gateway) loadOrderedCandidates(ctx context.Context, role string) ([]ProfileConfig, error) {
	rows, err := g.store.Pool.Query(ctx, `
		SELECT id::text, name, provider, model_id, base_url,
		       allow_pinned_local_host, api_key_enc, role_assignment, priority
		FROM llm_profiles
		WHERE is_enabled = TRUE
		  AND (role_assignment = $1 OR role_assignment = 'any')
		ORDER BY CASE WHEN role_assignment = $1 THEN 0 ELSE 1 END ASC, priority ASC
	`, role)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []ProfileConfig
	for rows.Next() {
		var p ProfileConfig
		var prov, encKey string
		if err := rows.Scan(&p.ID, &p.Name, &prov, &p.ModelID, &p.BaseURL, &p.AllowPinnedLocalHost, &encKey, &p.RoleAssignment, &p.Priority); err != nil {
			return nil, err
		}
		p.Provider = ProviderKind(prov)
		if encKey != "" {
			plain, err := g.cipher.Decrypt(profileKeyPurpose, p.ID, encKey)
			if err != nil {
				return nil, fmt.Errorf("decrypt key for profile %s: %w", p.Name, err)
			}
			p.APIKeyPlain = string(plain)
		}
		list = append(list, p)
	}
	return list, rows.Err()
}

func (g *Gateway) loadDecryptedProfileByID(ctx context.Context, profileID string) (ProfileConfig, error) {
	var p ProfileConfig
	var prov, encKey string
	err := g.store.Pool.QueryRow(ctx, `
		SELECT id::text, name, provider, model_id, base_url,
		       allow_pinned_local_host, api_key_enc, role_assignment, priority, is_enabled
		FROM llm_profiles WHERE id = $1
	`, profileID).Scan(&p.ID, &p.Name, &prov, &p.ModelID, &p.BaseURL, &p.AllowPinnedLocalHost, &encKey, &p.RoleAssignment, &p.Priority, &p.IsEnabled)
	if err != nil {
		return ProfileConfig{}, errors.New("profile not found")
	}
	p.Provider = ProviderKind(prov)
	if encKey != "" {
		plain, err := g.cipher.Decrypt(profileKeyPurpose, p.ID, encKey)
		if err != nil {
			return ProfileConfig{}, err
		}
		p.APIKeyPlain = string(plain)
	}
	return p, nil
}

func (g *Gateway) recordTranscript(ctx context.Context, prof ProfileConfig, req CompletionRequest, resp *CompletionResponse) {
	reqBytes := ScrubJSON(req, prof.APIKeyPlain)
	respBytes := ScrubJSON(resp, prof.APIKeyPlain)

	var opPtr, wrPtr *string
	if req.OperationID != "" {
		opPtr = &req.OperationID
	}
	if req.WorkerRunID != "" {
		wrPtr = &req.WorkerRunID
	}

	_, _ = g.store.Pool.Exec(ctx, `
		INSERT INTO llm_transcripts (
			operation_id, worker_run_id, llm_profile_id, agent_role,
			prompt_tokens, output_tokens, latency_ms, request_json, response_json
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`, opPtr, wrPtr, prof.ID, req.AgentRole,
		resp.Usage.InputTokens, resp.Usage.OutputTokens, resp.LatencyMS, reqBytes, respBytes)
}

func (g *Gateway) isCircuitOpen(profileID string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	st, ok := g.breakers[profileID]
	if !ok || st.openUntil.IsZero() {
		return false
	}
	if time.Now().After(st.openUntil) {
		delete(g.breakers, profileID)
		return false
	}
	return true
}

func (g *Gateway) recordFailure(profileID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	st := g.breakers[profileID]
	st.failures++
	if st.failures >= circuitFailureThreshold {
		st.openUntil = time.Now().Add(circuitCooldownDuration)
	}
	g.breakers[profileID] = st
}

func (g *Gateway) recordSuccess(profileID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.breakers, profileID)
}
