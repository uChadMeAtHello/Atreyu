// Package personas implements Auth-Twin (Atreyu's Multi-Persona BOLA/IDOR
// Differential Access-Control Engine) and PostgreSQL persistence for EchoPost
// OAST callback correlation.
package personas

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	"atreyu/internal/crypto"
	"atreyu/internal/db"
	"atreyu/internal/guard"
	"atreyu/internal/llm"
	"atreyu/internal/oast"
)

const (
	personaHeadersPurpose = "workspace_personas.headers"
	maxBOLARespBytes      = 256 * 1024
)

var allowedBOLAMethods = map[string]bool{
	"GET":     true,
	"HEAD":    true,
	"POST":    true,
	"OPTIONS": true,
}

type Persona struct {
	ID            string            `json:"id"`
	WorkspaceID   string            `json:"workspace_id"`
	Name          string            `json:"name"`
	PrivilegeTier string            `json:"privilege_tier"`
	HeaderKeys    []string          `json:"header_keys"`
	HeadersPlain  map[string]string `json:"-"`
	CreatedAt     string            `json:"created_at"`
}

type BOLATestRequest struct {
	WorkspaceID   string `json:"workspace_id"`
	OperationID   string `json:"operation_id,omitempty"`
	TargetURL     string `json:"target_url"`
	Method        string `json:"method"`
	Body          string `json:"body,omitempty"`
	ContentType   string `json:"content_type,omitempty"`
	HighPersonaID string `json:"high_persona_id"`
	LowPersonaID  string `json:"low_persona_id,omitempty"`
}

type PersonaObservation struct {
	PersonaName string   `json:"persona_name"`
	Tier        string   `json:"tier"`
	StatusCode  int      `json:"status_code"`
	ByteLength  int      `json:"byte_length"`
	Entropy     float64  `json:"shannon_entropy"`
	JSONKeys    []string `json:"json_keys,omitempty"`
}

type BOLAVerdict struct {
	AuditID          string             `json:"audit_id,omitempty"`
	TargetURL        string             `json:"target_url"`
	Method           string             `json:"method"`
	HighObservation  PersonaObservation `json:"high_observation"`
	LowObservation   PersonaObservation `json:"low_observation"`
	SchemaSimilarity float64            `json:"schema_similarity"`
	Vulnerable       bool               `json:"vulnerable"`
	Severity         string             `json:"severity"`
	CWE              string             `json:"cwe"`
	Summary          string             `json:"summary"`
}

type OASTProbe struct {
	ID           string          `json:"id"`
	WorkspaceID  string          `json:"workspace_id"`
	OperationID  string          `json:"operation_id,omitempty"`
	IntentNodeID string          `json:"intent_node_id,omitempty"`
	Token        string          `json:"token"`
	Label        string          `json:"label"`
	CallbackURL  string          `json:"callback_url"`
	HitCount     int             `json:"hit_count"`
	LastHitAt    *string         `json:"last_hit_at,omitempty"`
	LastHitJSON  json.RawMessage `json:"last_hit_json,omitempty"`
	CreatedAt    string          `json:"created_at"`
}

type Service struct {
	store      *db.Store
	cipher     *crypto.EnvelopeCipher
	hmacSecret []byte
	mtlsClient *http.Client
	runnerBase string
}

func NewService(
	store *db.Store,
	cipher *crypto.EnvelopeCipher,
	hmacSecret []byte,
	mtlsClient *http.Client,
	runnerBaseURL string,
) *Service {
	return &Service{
		store:      store,
		cipher:     cipher,
		hmacSecret: hmacSecret,
		mtlsClient: mtlsClient,
		runnerBase: strings.TrimRight(runnerBaseURL, "/"),
	}
}

func (s *Service) UpsertPersona(ctx context.Context, wsID, name, tier string, headers map[string]string) (Persona, error) {
	cleanName := strings.TrimSpace(name)
	cleanTier := strings.ToLower(strings.TrimSpace(tier))
	if cleanName == "" {
		return Persona{}, errors.New("persona name is required")
	}
	if cleanTier != "high" && cleanTier != "low" && cleanTier != "anonymous" {
		return Persona{}, errors.New("privilege_tier must be high, low, or anonymous")
	}

	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return Persona{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var id string
	var created time.Time
	err = tx.QueryRow(
		ctx,
		`INSERT INTO workspace_personas (workspace_id, name, privilege_tier, headers_enc)
		 VALUES (
		     $1,
		     $2,
		     $3,
		     ''
		 )
		 ON CONFLICT (workspace_id, name)
		 DO UPDATE SET privilege_tier = EXCLUDED.privilege_tier
		 RETURNING id::text, created_at`,
		wsID,
		cleanName,
		cleanTier,
	).Scan(&id, &created)
	if err != nil {
		return Persona{}, err
	}

	var keys []string
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	if cleanTier != "anonymous" && len(headers) > 0 {
		rawHdr, err := json.Marshal(headers)
		if err != nil {
			return Persona{}, err
		}
		sealed, err := s.cipher.Encrypt(personaHeadersPurpose, id, rawHdr)
		if err != nil {
			return Persona{}, err
		}
		_, err = tx.Exec(
			ctx,
			`UPDATE workspace_personas
			 SET headers_enc = $2
			 WHERE id = $1`,
			id,
			sealed,
		)
		if err != nil {
			return Persona{}, err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return Persona{}, err
	}

	return Persona{
		ID:            id,
		WorkspaceID:   wsID,
		Name:          cleanName,
		PrivilegeTier: cleanTier,
		HeaderKeys:    keys,
		CreatedAt:     created.UTC().Format(time.RFC3339),
	}, nil
}

func (s *Service) ListPersonas(ctx context.Context, wsID string) ([]Persona, error) {
	rows, err := s.store.Pool.Query(
		ctx,
		`SELECT id::text, workspace_id::text, name, privilege_tier, headers_enc, created_at
		 FROM workspace_personas
		 WHERE workspace_id = $1
		 ORDER BY created_at ASC`,
		wsID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Persona
	for rows.Next() {
		var p Persona
		var enc string
		var ts time.Time
		if err := rows.Scan(&p.ID, &p.WorkspaceID, &p.Name, &p.PrivilegeTier, &enc, &ts); err != nil {
			return nil, err
		}
		if enc != "" && s.cipher != nil {
			if plain, dErr := s.cipher.Decrypt(personaHeadersPurpose, p.ID, enc); dErr == nil {
				var m map[string]string
				if json.Unmarshal(plain, &m) == nil {
					for k := range m {
						p.HeaderKeys = append(p.HeaderKeys, k)
					}
					sort.Strings(p.HeaderKeys)
				}
			}
		}
		p.CreatedAt = ts.UTC().Format(time.RFC3339)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Service) loadDecryptedPersona(ctx context.Context, wsID, personaIDOrName string) (Persona, error) {
	var p Persona
	var enc string
	var ts time.Time
	err := s.store.Pool.QueryRow(
		ctx,
		`SELECT id::text, workspace_id::text, name, privilege_tier, headers_enc, created_at
		 FROM workspace_personas
		 WHERE workspace_id = $1
		   AND (
		       id::text = $2
		       OR LOWER(name) = LOWER($2)
		       OR LOWER(privilege_tier) = LOWER($2)
		   )
		 ORDER BY created_at ASC
		 LIMIT 1`,
		wsID,
		strings.TrimSpace(personaIDOrName),
	).Scan(&p.ID, &p.WorkspaceID, &p.Name, &p.PrivilegeTier, &enc, &ts)
	if err != nil {
		return Persona{}, errors.New("persona not found in workspace")
	}
	p.HeadersPlain = make(map[string]string)
	if enc != "" && s.cipher != nil {
		plain, err := s.cipher.Decrypt(personaHeadersPurpose, p.ID, enc)
		if err != nil {
			return Persona{}, err
		}
		_ = json.Unmarshal(plain, &p.HeadersPlain)
	}
	p.CreatedAt = ts.UTC().Format(time.RFC3339)
	return p, nil
}

func (s *Service) ExecuteDifferentialReplay(
	ctx context.Context,
	rules []guard.ScopeRule,
	req BOLATestRequest,
) (BOLAVerdict, error) {
	allowed, reason := guard.EvaluateTargetScope(req.TargetURL, rules)
	if !allowed {
		return BOLAVerdict{}, fmt.Errorf("roe_blocked: %s", reason)
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = "GET"
	}
	if !allowedBOLAMethods[method] {
		return BOLAVerdict{}, errors.New("bola replay supports non-destructive GET, HEAD, POST, and OPTIONS only")
	}

	highP, err := s.loadDecryptedPersona(ctx, req.WorkspaceID, req.HighPersonaID)
	if err != nil {
		return BOLAVerdict{}, fmt.Errorf("high_persona: %w", err)
	}

	lowP := Persona{
		Name:          "Unauthenticated (Anonymous)",
		PrivilegeTier: "anonymous",
		HeadersPlain:  map[string]string{},
	}
	if strings.TrimSpace(req.LowPersonaID) != "" {
		lowP, err = s.loadDecryptedPersona(ctx, req.WorkspaceID, req.LowPersonaID)
		if err != nil {
			return BOLAVerdict{}, fmt.Errorf("low_persona: %w", err)
		}
	}

	verdict, err := RunDirectDifferential(ctx, req.TargetURL, method, req.ContentType, req.Body, highP, lowP)
	if err != nil {
		return BOLAVerdict{}, err
	}

	if s.store == nil {
		return verdict, nil
	}

	matrixBytes, _ := json.Marshal(verdict)
	opID := strings.TrimSpace(req.OperationID)
	if opID == "" {
		_ = s.store.Pool.QueryRow(
			ctx,
			`SELECT id::text
			 FROM operations
			 WHERE workspace_id = $1
			 ORDER BY created_at DESC LIMIT 1`,
			req.WorkspaceID,
		).Scan(&opID)
	}
	var opPtr *string
	if opID != "" {
		opPtr = &opID
	}

	_ = s.store.Pool.QueryRow(
		ctx,
		`INSERT INTO bola_audits (
		     workspace_id, operation_id, target_url, method, high_persona_name,
		     low_persona_name, high_status, low_status, schema_similarity,
		     vulnerable, verdict_summary, matrix_json
		 ) VALUES (
		     $1,
		     $2,
		     $3,
		     $4,
		     $5,
		     $6,
		     $7,
		     $8,
		     $9,
		     $10,
		     $11,
		     $12::jsonb
		 ) RETURNING id::text`,
		req.WorkspaceID,
		opPtr,
		req.TargetURL,
		method,
		highP.Name,
		lowP.Name,
		verdict.HighObservation.StatusCode,
		verdict.LowObservation.StatusCode,
		verdict.SchemaSimilarity,
		verdict.Vulnerable,
		verdict.Summary,
		string(matrixBytes),
	).Scan(&verdict.AuditID)

	if verdict.Vulnerable && opID != "" {
		title := fmt.Sprintf("%s Broken Access Control (BOLA) on %s %s", verdict.CWE, method, req.TargetURL)
		proof := fmt.Sprintf(
			"Auth-Twin differential replay confirmed `%s` (%s) received HTTP `%d` with `%.0f%%` schema similarity to `%s` (`%d` bytes vs `%d` bytes).",
			lowP.Name, lowP.PrivilegeTier, verdict.LowObservation.StatusCode,
			verdict.SchemaSimilarity*100, highP.Name,
			verdict.LowObservation.ByteLength, verdict.HighObservation.ByteLength,
		)
		s.recordDeduplicatedFinding(ctx, opID, title, verdict.Severity, proof)
	}

	return verdict, nil
}

func (s *Service) ListBOLAAudits(ctx context.Context, wsID string) ([]map[string]any, error) {
	rows, err := s.store.Pool.Query(
		ctx,
		`SELECT id::text, target_url, method, high_persona_name, low_persona_name,
		        high_status, low_status, schema_similarity, vulnerable, verdict_summary, created_at
		 FROM bola_audits
		 WHERE workspace_id = $1
		 ORDER BY created_at DESC LIMIT 50`,
		wsID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []map[string]any
	for rows.Next() {
		var id, u, m, hp, lp, sum string
		var hs, ls int
		var sim float64
		var vuln bool
		var ts time.Time
		if rows.Scan(&id, &u, &m, &hp, &lp, &hs, &ls, &sim, &vuln, &sum, &ts) == nil {
			out = append(out, map[string]any{
				"id":                id,
				"target_url":        u,
				"method":            m,
				"high_persona":      hp,
				"low_persona":       lp,
				"high_status":       hs,
				"low_status":        ls,
				"schema_similarity": sim,
				"vulnerable":        vuln,
				"summary":           sum,
				"created_at":        ts.UTC().Format(time.RFC3339),
			})
		}
	}
	return out, rows.Err()
}

func RunDirectDifferential(
	ctx context.Context,
	targetURL, method, contentType, body string,
	highP, lowP Persona,
) (BOLAVerdict, error) {
	client, err := llm.NewHardenedHTTPClient(targetURL, true, 15*time.Second)
	if err != nil {
		return BOLAVerdict{}, err
	}
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	highStatus, highBody, err := sendPersonaHTTP(ctx, client, targetURL, method, contentType, body, highP.HeadersPlain)
	if err != nil {
		return BOLAVerdict{}, fmt.Errorf("high persona request failed: %w", err)
	}
	lowStatus, lowBody, err := sendPersonaHTTP(ctx, client, targetURL, method, contentType, body, lowP.HeadersPlain)
	if err != nil {
		return BOLAVerdict{}, fmt.Errorf("low persona request failed: %w", err)
	}

	return ComparePersonaResponses(targetURL, method, highP, highStatus, highBody, lowP, lowStatus, lowBody), nil
}

func ComparePersonaResponses(
	targetURL, method string,
	highP Persona, highStatus int, highBody []byte,
	lowP Persona, lowStatus int, lowBody []byte,
) BOLAVerdict {
	highKeys, highIsErrObj := extractJSONKeys(highBody)
	lowKeys, lowIsErrObj := extractJSONKeys(lowBody)

	highObs := PersonaObservation{
		PersonaName: highP.Name,
		Tier:        highP.PrivilegeTier,
		StatusCode:  highStatus,
		ByteLength:  len(highBody),
		Entropy:     shannonEntropy(highBody),
		JSONKeys:    highKeys,
	}
	lowObs := PersonaObservation{
		PersonaName: lowP.Name,
		Tier:        lowP.PrivilegeTier,
		StatusCode:  lowStatus,
		ByteLength:  len(lowBody),
		Entropy:     shannonEntropy(lowBody),
		JSONKeys:    lowKeys,
	}

	sim := computeSimilarity(highKeys, lowKeys, highBody, lowBody)
	vulnerable := false
	sev := "info"
	cwe := "CWE-284"
	summary := fmt.Sprintf("Access control enforced (%s received HTTP %d vs %s HTTP %d).", lowP.Name, lowStatus, highP.Name, highStatus)

	if highStatus >= 200 && highStatus < 300 && lowStatus >= 200 && lowStatus < 300 && len(highBody) > 2 {
		if !(lowIsErrObj && !highIsErrObj) && sim >= 0.75 {
			vulnerable = true
			if lowP.PrivilegeTier == "anonymous" {
				sev = "critical"
				cwe = "CWE-284"
			} else {
				sev = "high"
				cwe = "CWE-639"
			}
			summary = fmt.Sprintf(
				"POTENTIAL BOLA/IDOR: %s (%s) received HTTP %d matching %.0f%% of %s's response schema.",
				lowP.Name, lowP.PrivilegeTier, lowStatus, sim*100, highP.Name,
			)
		}
	}

	return BOLAVerdict{
		TargetURL:        targetURL,
		Method:           method,
		HighObservation:  highObs,
		LowObservation:   lowObs,
		SchemaSimilarity: math.Round(sim*10000) / 10000,
		Vulnerable:       vulnerable,
		Severity:         sev,
		CWE:              cwe,
		Summary:          summary,
	}
}

func (s *Service) MintOASTProbe(ctx context.Context, wsID, opID, intentNodeID, label, baseCallbackOrigin string) (OASTProbe, error) {
	tok, err := oast.MintToken(s.hmacSecret)
	if err != nil {
		return OASTProbe{}, err
	}
	origin := strings.TrimRight(strings.TrimSpace(baseCallbackOrigin), "/")
	if origin == "" {
		origin = "http://host.docker.internal:8789"
	}
	cbURL := origin + "/c/" + tok

	if opID == "" {
		_ = s.store.Pool.QueryRow(
			ctx,
			`SELECT id::text
			 FROM operations
			 WHERE workspace_id = $1
			 ORDER BY created_at DESC LIMIT 1`,
			wsID,
		).Scan(&opID)
	}
	var opPtr, intentPtr *string
	if opID != "" {
		opPtr = &opID
	}
	if strings.TrimSpace(intentNodeID) != "" {
		intentPtr = &intentNodeID
	}

	var id string
	var created time.Time
	err = s.store.Pool.QueryRow(
		ctx,
		`INSERT INTO oast_probes (workspace_id, operation_id, intent_node_id, token, label, callback_url)
		 VALUES (
		     $1,
		     $2,
		     $3,
		     $4,
		     $5,
		     $6
		 ) RETURNING id::text, created_at`,
		wsID,
		opPtr,
		intentPtr,
		tok,
		strings.TrimSpace(label),
		cbURL,
	).Scan(&id, &created)
	if err != nil {
		return OASTProbe{}, err
	}

	return OASTProbe{
		ID:           id,
		WorkspaceID:  wsID,
		OperationID:  opID,
		IntentNodeID: intentNodeID,
		Token:        tok,
		Label:        strings.TrimSpace(label),
		CallbackURL:  cbURL,
		CreatedAt:    created.UTC().Format(time.RFC3339),
	}, nil
}

func (s *Service) PollAndCorrelateOAST(ctx context.Context) ([]OASTProbe, error) {
	if s.mtlsClient == nil || s.runnerBase == "" || s.store == nil {
		return nil, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.runnerBase+"/v1/oast/drain", bytes.NewReader([]byte(`{"max":100}`)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.mtlsClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var payload struct {
		Hits []oast.Interaction `json:"hits"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}

	var matched []OASTProbe
	for _, hit := range payload.Hits {
		if !oast.VerifyToken(s.hmacSecret, hit.Token) {
			continue
		}
		hitJSON := oast.MarshalHit(hit)

		var p OASTProbe
		var lastAt time.Time
		var created time.Time
		err := s.store.Pool.QueryRow(
			ctx,
			`UPDATE oast_probes
			 SET hit_count     = hit_count + 1,
			     last_hit_at   = $2,
			     last_hit_json = $3::jsonb
			 WHERE token = $1
			 RETURNING id::text, workspace_id::text, COALESCE(operation_id::text, ''),
			           COALESCE(intent_node_id::text, ''), token, label, callback_url,
			           hit_count, last_hit_at, last_hit_json, created_at`,
			hit.Token,
			hit.ReceivedAt,
			string(hitJSON),
		).Scan(
			&p.ID, &p.WorkspaceID, &p.OperationID, &p.IntentNodeID,
			&p.Token, &p.Label, &p.CallbackURL, &p.HitCount, &lastAt, &p.LastHitJSON, &created,
		)
		if err != nil {
			continue
		}
		lastStr := lastAt.UTC().Format(time.RFC3339)
		p.LastHitAt = &lastStr
		p.CreatedAt = created.UTC().Format(time.RFC3339)
		matched = append(matched, p)

		if p.OperationID != "" {
			title := fmt.Sprintf("CWE-918 Verified Out-of-Band Callback Received (%s)", nonEmpty(p.Label, p.Token[:12]))
			proof := fmt.Sprintf(
				"EchoPost verified HMAC-authenticated out-of-band `%s` callback from `%s` on `%s` (User-Agent: `%s`).",
				hit.Method, hit.RemoteIP, hit.Path, llm.ScrubString(hit.UserAgent),
			)
			s.recordDeduplicatedFinding(ctx, p.OperationID, title, "critical", proof)
		}
	}
	return matched, nil
}

func (s *Service) ListOASTProbes(ctx context.Context, wsID string) ([]OASTProbe, error) {
	_, _ = s.PollAndCorrelateOAST(ctx)

	rows, err := s.store.Pool.Query(
		ctx,
		`SELECT id::text, workspace_id::text, COALESCE(operation_id::text, ''),
		        COALESCE(intent_node_id::text, ''), token, label, callback_url,
		        hit_count, last_hit_at, last_hit_json, created_at
		 FROM oast_probes
		 WHERE workspace_id = $1
		 ORDER BY created_at DESC LIMIT 50`,
		wsID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []OASTProbe
	for rows.Next() {
		var p OASTProbe
		var lastAt *time.Time
		var created time.Time
		if err := rows.Scan(
			&p.ID, &p.WorkspaceID, &p.OperationID, &p.IntentNodeID,
			&p.Token, &p.Label, &p.CallbackURL, &p.HitCount, &lastAt, &p.LastHitJSON, &created,
		); err != nil {
			return nil, err
		}
		if lastAt != nil {
			sStr := lastAt.UTC().Format(time.RFC3339)
			p.LastHitAt = &sStr
		}
		p.CreatedAt = created.UTC().Format(time.RFC3339)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Service) recordDeduplicatedFinding(ctx context.Context, opID, title, severity, proof string) {
	var existing int
	_ = s.store.Pool.QueryRow(
		ctx,
		`SELECT COUNT(*)
		 FROM findings
		 WHERE operation_id = $1
		   AND title = $2`,
		opID,
		title,
	).Scan(&existing)
	if existing > 0 {
		return
	}
	var nodeID string
	_ = s.store.Pool.QueryRow(
		ctx,
		`INSERT INTO exploration_nodes (operation_id, node_type, status, title, body)
		 VALUES (
		     $1,
		     'finding',
		     'done',
		     $2,
		     $3
		 ) RETURNING id::text`,
		opID,
		title,
		proof,
	).Scan(&nodeID)
	var nodePtr *string
	if nodeID != "" {
		nodePtr = &nodeID
	}
	_, _ = s.store.Pool.Exec(
		ctx,
		`INSERT INTO findings (operation_id, exploration_node_id, title, severity, proof_markdown)
		 VALUES (
		     $1,
		     $2,
		     $3,
		     $4,
		     $5
		 )`,
		opID,
		nodePtr,
		title,
		severity,
		proof,
	)
}

func sendPersonaHTTP(
	ctx context.Context,
	client *http.Client,
	targetURL, method, contentType, body string,
	headers map[string]string,
) (int, []byte, error) {
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBOLARespBytes))
	return resp.StatusCode, raw, err
}

func extractJSONKeys(raw []byte) ([]string, bool) {
	var parsed any
	if json.Unmarshal(raw, &parsed) != nil {
		return nil, false
	}
	keySet := make(map[string]bool)
	walkJSONKeys("", parsed, keySet, 0)

	var keys []string
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	isErrOnly := false
	if m, ok := parsed.(map[string]any); ok && len(m) <= 2 {
		if _, hasErr := m["error"]; hasErr {
			isErrOnly = true
		}
	}
	return keys, isErrOnly
}

func walkJSONKeys(prefix string, val any, out map[string]bool, depth int) {
	if depth > 5 {
		return
	}
	switch v := val.(type) {
	case map[string]any:
		for k, child := range v {
			path := k
			if prefix != "" {
				path = prefix + "." + k
			}
			out[path] = true
			walkJSONKeys(path, child, out, depth+1)
		}
	case []any:
		if len(v) > 0 {
			walkJSONKeys(prefix+"[]", v[0], out, depth+1)
		}
	}
}

func computeSimilarity(k1, k2 []string, b1, b2 []byte) float64 {
	if len(k1) > 0 || len(k2) > 0 {
		set1 := make(map[string]bool, len(k1))
		for _, k := range k1 {
			set1[k] = true
		}
		inter := 0
		union := len(set1)
		for _, k := range k2 {
			if set1[k] {
				inter++
			} else {
				union++
			}
		}
		if union == 0 {
			return 0
		}
		return float64(inter) / float64(union)
	}
	maxLen := math.Max(float64(len(b1)), float64(len(b2)))
	if maxLen == 0 {
		return 1.0
	}
	minLen := math.Min(float64(len(b1)), float64(len(b2)))
	return minLen / maxLen
}

func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	total := float64(len(data))
	ent := 0.0
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / total
			ent -= p * math.Log2(p)
		}
	}
	return math.Round(ent*1000) / 1000
}

func nonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
