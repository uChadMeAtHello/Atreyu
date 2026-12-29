// Package chains implements Phase 11's Multi-Hop Kill-Chain & Attack-Path
// Synthesizer (mapped to MITRE ATT&CK and OWASP Top 10), Business-Logic
// Hypothesis Engine, and Multimodal Vision Architecture Surface Extractor.
//
// Works deterministically in Zero-LLM mode AND automatically upgrades to
// Frontier OpenAI high-effort strict JSON-Schema reasoning when a model is active.
package chains

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"atreyu/internal/db"
	"atreyu/internal/graph"
	"atreyu/internal/guard"
	"atreyu/internal/llm"
)

// ChainStep represents one causal hop in a multi-step attack path.
type ChainStep struct {
	Stage          int    `json:"stage"`
	PhaseName      string `json:"phase_name"`
	NodeOrFinding  string `json:"node_or_finding"`
	MITRETechnique string `json:"mitre_technique"`
	OWASPCategory  string `json:"owasp_category"`
	EvidenceNote   string `json:"evidence_note"`
}

// KillChain represents a synthesized multi-hop attack path across the Dual-Graph.
type KillChain struct {
	ID              string      `json:"id,omitempty"`
	WorkspaceID     string      `json:"workspace_id"`
	OperationID     string      `json:"operation_id,omitempty"`
	Title           string      `json:"title"`
	Severity        string      `json:"severity"`
	CompositeScore  float64     `json:"composite_score"`
	MITRETechniques []string    `json:"mitre_techniques"`
	OWASPCategories []string    `json:"owasp_categories"`
	Steps           []ChainStep `json:"steps"`
	NarrativeMD     string      `json:"narrative_md"`
	SourceMode      string      `json:"source_mode"` // "deterministic_graph" | "frontier_openai_hybrid"
	CreatedAt       string      `json:"created_at,omitempty"`
}

// LogicHypothesis represents a non-destructive business-logic verification plan.
type LogicHypothesis struct {
	ID               string `json:"id,omitempty"`
	WorkspaceID      string `json:"workspace_id"`
	OperationID      string `json:"operation_id,omitempty"`
	EndpointURL      string `json:"endpoint_url"`
	CWEID            string `json:"cwe_id"`
	OWASPCategory    string `json:"owasp_category"`
	Priority         string `json:"priority"`
	HypothesisTitle  string `json:"hypothesis_title"`
	VerificationPlan string `json:"verification_plan"`
	Status           string `json:"status"`
	CreatedAt        string `json:"created_at,omitempty"`
}

// VisionSurfaceResult summarizes endpoints and trust boundaries extracted from an image.
type VisionSurfaceResult struct {
	AcceptedEndpoints  []string `json:"accepted_endpoints"`
	SkippedOutOfScope  []string `json:"skipped_out_of_scope"`
	ArchitectureNotes  []string `json:"architecture_notes"`
	ReasoningEffort    string   `json:"reasoning_effort"`
}

// Service coordinates Kill-Chain synthesis, Logic Hypotheses, and Vision extraction.
type Service struct {
	store     *db.Store
	repo      graph.Repository
	completer llm.Completer
}

func NewService(store *db.Store, repo graph.Repository, completer llm.Completer) *Service {
	return &Service{
		store:     store,
		repo:      repo,
		completer: completer,
	}
}

var killChainStrictSchema = json.RawMessage(`{
  "type": "object",
  "properties": {
    "chains": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "title": {"type": "string"},
          "severity": {"type": "string", "enum": ["critical", "high", "medium", "low"]},
          "composite_score": {"type": "number"},
          "narrative_md": {"type": "string"},
          "steps": {
            "type": "array",
            "items": {
              "type": "object",
              "properties": {
                "stage": {"type": "integer"},
                "phase_name": {"type": "string"},
                "node_or_finding": {"type": "string"},
                "mitre_technique": {"type": "string"},
                "owasp_category": {"type": "string"},
                "evidence_note": {"type": "string"}
              },
              "required": ["stage", "phase_name", "node_or_finding", "mitre_technique", "owasp_category", "evidence_note"],
              "additionalProperties": false
            }
          }
        },
        "required": ["title", "severity", "composite_score", "narrative_md", "steps"],
        "additionalProperties": false
      }
    }
  },
  "required": ["chains"],
  "additionalProperties": false
}`)

var visionSurfaceStrictSchema = json.RawMessage(`{
  "type": "object",
  "properties": {
    "candidate_urls": {"type": "array", "items": {"type": "string"}},
    "architecture_notes": {"type": "array", "items": {"type": "string"}}
  },
  "required": ["candidate_urls", "architecture_notes"],
  "additionalProperties": false
}`)

// SynthesizeKillChains correlates Dual-Graph findings and facts into MITRE ATT&CK /
// OWASP multi-hop chains (deterministically first, then enhanced via Frontier OpenAI).
func (s *Service) SynthesizeKillChains(ctx context.Context, workspaceID, operationID string) ([]KillChain, error) {
	findings, err := s.repo.ListFindings(ctx, workspaceID, operationID)
	if err != nil {
		return nil, err
	}
	assets, _ := s.repo.ListAssets(ctx, workspaceID, "", "")

	synthesized := buildDeterministicChains(workspaceID, operationID, findings, assets)

	// Upgrade with Frontier OpenAI High-Reasoning pass if a model is available
	if s.completer != nil && len(findings) > 0 {
		if aiChains, ok := s.tryFrontierChainPass(ctx, workspaceID, operationID, findings, assets); ok {
			synthesized = append(aiChains, synthesized...)
		}
	}

	if s.store != nil && len(synthesized) > 0 {
		// Replace prior workspace chains cleanly on re-synthesis
		_, _ = s.store.Pool.Exec(
			ctx,
			`DELETE FROM kill_chains WHERE workspace_id = $1`,
			workspaceID,
		)
		for i := range synthesized {
			c := &synthesized[i]
			mitreJSON, _ := json.Marshal(emptyStrSlice(c.MITRETechniques))
			owaspJSON, _ := json.Marshal(emptyStrSlice(c.OWASPCategories))
			stepsJSON, _ := json.Marshal(c.Steps)
			var opPtr *string
			if c.OperationID != "" {
				opPtr = &c.OperationID
			}
			var created time.Time
			_ = s.store.Pool.QueryRow(
				ctx,
				`INSERT INTO kill_chains (
				     workspace_id, operation_id, title, severity, composite_score,
				     mitre_techniques, owasp_categories, steps_json, narrative_md, source_mode
				 ) VALUES (
				     $1,
				     $2,
				     $3,
				     $4,
				     $5,
				     $6::jsonb,
				     $7::jsonb,
				     $8::jsonb,
				     $9,
				     $10
				 ) RETURNING id::text, created_at`,
				workspaceID,
				opPtr,
				c.Title,
				c.Severity,
				c.CompositeScore,
				string(mitreJSON),
				string(owaspJSON),
				string(stepsJSON),
				c.NarrativeMD,
				c.SourceMode,
			).Scan(&c.ID, &created)
			if !created.IsZero() {
				c.CreatedAt = created.UTC().Format(time.RFC3339)
			}
		}
	}

	return synthesized, nil
}

// ListKillChains returns stored multi-hop attack paths for workspaceID.
func (s *Service) ListKillChains(ctx context.Context, workspaceID string) ([]KillChain, error) {
	if s.store == nil {
		return nil, nil
	}
	rows, err := s.store.Pool.Query(
		ctx,
		`SELECT id::text, workspace_id::text, COALESCE(operation_id::text, ''),
		        title, severity, composite_score, mitre_techniques::text,
		        owasp_categories::text, steps_json::text, narrative_md, source_mode, created_at
		 FROM kill_chains
		 WHERE workspace_id = $1
		 ORDER BY composite_score DESC, created_at DESC LIMIT 30`,
		workspaceID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []KillChain
	for rows.Next() {
		var c KillChain
		var mitreRaw, owaspRaw, stepsRaw string
		var ts time.Time
		if err := rows.Scan(
			&c.ID, &c.WorkspaceID, &c.OperationID, &c.Title, &c.Severity,
			&c.CompositeScore, &mitreRaw, &owaspRaw, &stepsRaw, &c.NarrativeMD, &c.SourceMode, &ts,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(mitreRaw), &c.MITRETechniques)
		_ = json.Unmarshal([]byte(owaspRaw), &c.OWASPCategories)
		_ = json.Unmarshal([]byte(stepsRaw), &c.Steps)
		c.CreatedAt = ts.UTC().Format(time.RFC3339)
		out = append(out, c)
	}
	return out, rows.Err()
}

// GenerateLogicHypotheses builds structured, non-destructive business-logic
// verification plans from discovered API routes (deterministically + optional OpenAI).
func (s *Service) GenerateLogicHypotheses(ctx context.Context, workspaceID, operationID string) ([]LogicHypothesis, error) {
	assets, err := s.repo.ListAssets(ctx, workspaceID, "", "")
	if err != nil {
		return nil, err
	}

	var hyps []LogicHypothesis
	seen := make(map[string]bool)

	for _, a := range assets {
		u := a.CanonicalValue
		lower := strings.ToLower(u)

		addHyp := func(h LogicHypothesis) {
			key := h.CWEID + "::" + h.EndpointURL
			if !seen[key] {
				seen[key] = true
				hyps = append(hyps, h)
			}
		}

		if strings.Contains(lower, "/users") || strings.Contains(lower, "/books") || strings.Contains(lower, "/orders") || strings.Contains(lower, "/basket") || strings.Contains(lower, "{") {
			addHyp(LogicHypothesis{
				WorkspaceID:      workspaceID,
				OperationID:      operationID,
				EndpointURL:      u,
				CWEID:            "CWE-639",
				OWASPCategory:    "OWASP API1:2023 Broken Object Level Authorization",
				Priority:         "high",
				HypothesisTitle:  "Cross-Persona Object Identifier Authorization Check",
				VerificationPlan: "Run Auth-Twin non-destructive GET differential replay comparing High-tier vs. Low/Anonymous persona response schemas on object identifiers.",
				Status:           "proposed",
			})
		}
		if strings.Contains(lower, "/admin") || strings.Contains(lower, "/internal") || strings.Contains(lower, "/_debug") || strings.Contains(lower, "/ftp") {
			addHyp(LogicHypothesis{
				WorkspaceID:      workspaceID,
				OperationID:      operationID,
				EndpointURL:      u,
				CWEID:            "CWE-284",
				OWASPCategory:    "OWASP API5:2023 Broken Function Level Authorization",
				Priority:         "critical",
				HypothesisTitle:  "Privileged Administrative Function Exposure Check",
				VerificationPlan: "Verify administrative/debug route enforces strict server-side role checks when replayed with unprivileged or anonymous credentials.",
				Status:           "proposed",
			})
		}
		if strings.Contains(lower, "/graphql") || strings.Contains(lower, "/search") || strings.Contains(lower, "?") {
			addHyp(LogicHypothesis{
				WorkspaceID:      workspaceID,
				OperationID:      operationID,
				EndpointURL:      u,
				CWEID:            "CWE-89",
				OWASPCategory:    "OWASP A03:2021 Injection / Query Boundary",
				Priority:         "high",
				HypothesisTitle:  "Query Parameter & Schema Boundary Validation",
				VerificationPlan: "Inspect query/filter parser error handling and GraphQL introspection exposure using read-only probes.",
				Status:           "proposed",
			})
		}
	}

	if s.store != nil && len(hyps) > 0 {
		_, _ = s.store.Pool.Exec(
			ctx,
			`DELETE FROM logic_hypotheses WHERE workspace_id = $1`,
			workspaceID,
		)
		for i := range hyps {
			h := &hyps[i]
			var opPtr *string
			if h.OperationID != "" {
				opPtr = &h.OperationID
			}
			var created time.Time
			_ = s.store.Pool.QueryRow(
				ctx,
				`INSERT INTO logic_hypotheses (
				     workspace_id, operation_id, endpoint_url, cwe_id, owasp_category,
				     priority, hypothesis_title, verification_plan, status
				 ) VALUES (
				     $1,
				     $2,
				     $3,
				     $4,
				     $5,
				     $6,
				     $7,
				     $8,
				     'proposed'
				 ) RETURNING id::text, created_at`,
				workspaceID,
				opPtr,
				h.EndpointURL,
				h.CWEID,
				h.OWASPCategory,
				h.Priority,
				h.HypothesisTitle,
				h.VerificationPlan,
			).Scan(&h.ID, &created)
			if !created.IsZero() {
				h.CreatedAt = created.UTC().Format(time.RFC3339)
			}
		}
	}

	return hyps, nil
}

// ListHypotheses returns stored business-logic hypotheses for workspaceID.
func (s *Service) ListHypotheses(ctx context.Context, workspaceID string) ([]LogicHypothesis, error) {
	if s.store == nil {
		return nil, nil
	}
	rows, err := s.store.Pool.Query(
		ctx,
		`SELECT id::text, workspace_id::text, COALESCE(operation_id::text, ''),
		        endpoint_url, cwe_id, owasp_category, priority,
		        hypothesis_title, verification_plan, status, created_at
		 FROM logic_hypotheses
		 WHERE workspace_id = $1
		 ORDER BY created_at DESC LIMIT 50`,
		workspaceID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []LogicHypothesis
	for rows.Next() {
		var h LogicHypothesis
		var ts time.Time
		if err := rows.Scan(
			&h.ID, &h.WorkspaceID, &h.OperationID, &h.EndpointURL, &h.CWEID,
			&h.OWASPCategory, &h.Priority, &h.HypothesisTitle, &h.VerificationPlan, &h.Status, &ts,
		); err != nil {
			return nil, err
		}
		h.CreatedAt = ts.UTC().Format(time.RFC3339)
		out = append(out, h)
	}
	return out, rows.Err()
}

// ExtractSurfaceFromDiagram uses Multimodal OpenAI Vision + strict JSON Schema to
// extract candidate URLs from an architecture diagram or screenshot, inserting ONLY
// ROE-approved URLs into the Workspace Asset Graph.
func (s *Service) ExtractSurfaceFromDiagram(
	ctx context.Context,
	rules []guard.ScopeRule,
	workspaceID, operationID, imageDataURI, contextHint string,
) (VisionSurfaceResult, error) {
	if _, err := llm.ValidateImageDataURI(imageDataURI); err != nil {
		return VisionSurfaceResult{}, err
	}
	if s.completer == nil {
		return VisionSurfaceResult{}, fmt.Errorf("vision extraction requires an enabled Vision-capable LLM profile in Intelligence")
	}

	prompt := "Analyze this architecture diagram or application screenshot. Extract complete http(s)://host:port/path endpoints visible and summarize trust-boundary observations."
	if strings.TrimSpace(contextHint) != "" {
		prompt += "\nOperator Context: " + strings.TrimSpace(contextHint)
	}

	resp, _, err := s.completer.Complete(ctx, llm.CompletionRequest{
		AgentRole:       "hypothesis",
		OperationID:     operationID,
		ReasoningEffort: "high",
		ResponseSchema: &llm.ResponseJSONSchema{
			Name:   "vision_surface_extraction",
			Strict: true,
			Schema: visionSurfaceStrictSchema,
		},
		Messages: []llm.Message{
			{Role: llm.RoleSystem, Content: "You are Atreyu Multimodal Surface Analyst. Return strict JSON matching the schema."},
			{Role: llm.RoleUser, Content: prompt, ImageDataURI: imageDataURI},
		},
	})
	if err != nil {
		return VisionSurfaceResult{}, err
	}

	var parsed struct {
		CandidateURLs     []string `json:"candidate_urls"`
		ArchitectureNotes []string `json:"architecture_notes"`
	}
	if err := json.Unmarshal([]byte(resp.Content), &parsed); err != nil {
		return VisionSurfaceResult{}, fmt.Errorf("vision JSON schema parse failed: %w", err)
	}

	res := VisionSurfaceResult{
		ArchitectureNotes: parsed.ArchitectureNotes,
		ReasoningEffort:   resp.ReasoningEffort,
	}

	var toInsert []graph.AssetInput
	for _, cand := range parsed.CandidateURLs {
		ok, _ := guard.EvaluateTargetScope(cand, rules)
		if !ok {
			res.SkippedOutOfScope = append(res.SkippedOutOfScope, cand)
			continue
		}
		host, port, pErr := guard.ParseTargetHostPort(cand)
		if pErr != nil {
			continue
		}
		portCopy := port
		toInsert = append(toInsert, graph.AssetInput{
			AssetType:      "endpoint",
			CanonicalValue: cand,
			Host:           host,
			Port:           &portCopy,
			Fingerprint:    map[string]any{"discovered_by": "openai_vision"},
		})
		res.AcceptedEndpoints = append(res.AcceptedEndpoints, cand)
	}

	if len(toInsert) > 0 {
		_, _ = s.repo.UpsertAssets(ctx, workspaceID, toInsert)
	}
	return res, nil
}

func (s *Service) tryFrontierChainPass(
	ctx context.Context,
	workspaceID, operationID string,
	findings []graph.FindingRecord,
	assets []graph.AssetRecord,
) ([]KillChain, bool) {
	var summary strings.Builder
	summary.WriteString(fmt.Sprintf("Discovered Assets (%d):\n", len(assets)))
	for i, a := range assets {
		if i >= 25 {
			break
		}
		summary.WriteString("- " + a.CanonicalValue + "\n")
	}
	summary.WriteString(fmt.Sprintf("\nVerified Findings (%d):\n", len(findings)))
	for _, f := range findings {
		summary.WriteString(fmt.Sprintf("- [%s] %s: %s\n", f.Severity, llm.ScrubString(f.Title), llm.ScrubString(f.ProofMarkdown)))
	}

	resp, _, err := s.completer.Complete(ctx, llm.CompletionRequest{
		AgentRole:       "chain_synthesizer",
		OperationID:     operationID,
		ReasoningEffort: "high",
		PromptCacheKey:  "chains:" + workspaceID,
		ResponseSchema: &llm.ResponseJSONSchema{
			Name:   "kill_chain_synthesis",
			Strict: true,
			Schema: killChainStrictSchema,
		},
		Messages: []llm.Message{
			{
				Role:    llm.RoleSystem,
				Content: "You are Atreyu Kill-Chain Synthesizer. Correlate recorded findings and surface assets into realistic multi-hop attack paths mapped to MITRE ATT&CK and OWASP categories. Do not generate destructive payloads.",
			},
			{Role: llm.RoleUser, Content: summary.String()},
		},
	})
	if err != nil {
		return nil, false
	}

	var wrapper struct {
		Chains []struct {
			Title          string      `json:"title"`
			Severity       string      `json:"severity"`
			CompositeScore float64     `json:"composite_score"`
			NarrativeMD    string      `json:"narrative_md"`
			Steps          []ChainStep `json:"steps"`
		} `json:"chains"`
	}
	if json.Unmarshal([]byte(resp.Content), &wrapper) != nil || len(wrapper.Chains) == 0 {
		return nil, false
	}

	var out []KillChain
	for _, item := range wrapper.Chains {
		score := math.Min(10.0, math.Max(0.0, math.Round(item.CompositeScore*10)/10))
		mitreSet := make(map[string]bool)
		owaspSet := make(map[string]bool)
		for _, st := range item.Steps {
			if st.MITRETechnique != "" {
				mitreSet[st.MITRETechnique] = true
			}
			if st.OWASPCategory != "" {
				owaspSet[st.OWASPCategory] = true
			}
		}
		out = append(out, KillChain{
			WorkspaceID:     workspaceID,
			OperationID:     operationID,
			Title:           item.Title,
			Severity:        item.Severity,
			CompositeScore:  score,
			MITRETechniques: sortedMapKeys(mitreSet),
			OWASPCategories: sortedMapKeys(owaspSet),
			Steps:           item.Steps,
			NarrativeMD:     item.NarrativeMD,
			SourceMode:      "frontier_openai_hybrid",
		})
	}
	return out, len(out) > 0
}

func buildDeterministicChains(
	workspaceID, operationID string,
	findings []graph.FindingRecord,
	assets []graph.AssetRecord,
) []KillChain {
	if len(findings) == 0 {
		return nil
	}

	var reconSteps []ChainStep
	var authSteps []ChainStep
	var impactSteps []ChainStep

	if len(assets) > 0 {
		reconSteps = append(reconSteps, ChainStep{
			Stage:          1,
			PhaseName:      "Surface Discovery & API Enumeration",
			NodeOrFinding:  fmt.Sprintf("%d Indexed Endpoints (e.g. %s)", len(assets), assets[0].CanonicalValue),
			MITRETechnique: "T1595 Active Scanning / Surface Mapping",
			OWASPCategory:  "OWASP API9:2023 Improper Inventory Management",
			EvidenceNote:   "Discovered reachable application endpoints in Workspace Asset Graph.",
		})
	}

	for _, f := range findings {
		tl := strings.ToLower(f.Title)
		switch {
		case strings.Contains(tl, "cwe-798") || strings.Contains(tl, "exposed") || strings.Contains(tl, "directory"):
			reconSteps = append(reconSteps, ChainStep{
				Stage:          1,
				PhaseName:      "Information / Secret Exposure",
				NodeOrFinding:  f.Title,
				MITRETechnique: "T1552 Unsecured Credentials / Information Exposure",
				OWASPCategory:  "OWASP A02:2021 Cryptographic / Secret Exposure",
				EvidenceNote:   truncateStr(llm.ScrubString(f.ProofMarkdown), 140),
			})
		case strings.Contains(tl, "jwt") || strings.Contains(tl, "cookie") || strings.Contains(tl, "cwe-347") || strings.Contains(tl, "cwe-1004") || strings.Contains(tl, "cwe-613"):
			authSteps = append(authSteps, ChainStep{
				Stage:          2,
				PhaseName:      "Session & Token Integrity Weakness",
				NodeOrFinding:  f.Title,
				MITRETechnique: "T1539 / T1550 Use Alternate Authentication Material",
				OWASPCategory:  "OWASP A07:2021 Identification & Authentication Failures",
				EvidenceNote:   truncateStr(llm.ScrubString(f.ProofMarkdown), 140),
			})
		default:
			mitre := "T1190 Exploit Public-Facing Application"
			owasp := "OWASP A03:2021 Injection"
			if strings.Contains(tl, "bola") || strings.Contains(tl, "cwe-639") || strings.Contains(tl, "cwe-284") {
				mitre = "T1078 Valid Accounts / Privilege Escalation"
				owasp = "OWASP API1:2023 Broken Object Level Authorization"
			} else if strings.Contains(tl, "cwe-918") || strings.Contains(tl, "callback") {
				mitre = "T1190 Server-Side Request Forgery Pivot"
				owasp = "OWASP A10:2021 Server-Side Request Forgery"
			}
			impactSteps = append(impactSteps, ChainStep{
				Stage:          3,
				PhaseName:      "Unauthorized Data / Control-Plane Impact",
				NodeOrFinding:  f.Title,
				MITRETechnique: mitre,
				OWASPCategory:  owasp,
				EvidenceNote:   truncateStr(llm.ScrubString(f.ProofMarkdown), 140),
			})
		}
	}

	var steps []ChainStep
	seq := 1
	for _, group := range [][]ChainStep{reconSteps, authSteps, impactSteps} {
		if len(group) > 0 {
			st := group[0]
			st.Stage = seq
			seq++
			steps = append(steps, st)
		}
	}
	if len(steps) == 1 && len(findings) >= 2 {
		steps = append(steps, ChainStep{
			Stage:          2,
			PhaseName:      "Compounded Application Weakness",
			NodeOrFinding:  findings[1].Title,
			MITRETechnique: "T1190 Exploit Public-Facing Application",
			OWASPCategory:  "OWASP Top 10 Compounded Risk",
			EvidenceNote:   truncateStr(llm.ScrubString(findings[1].ProofMarkdown), 140),
		})
	}

	mitreSet := make(map[string]bool)
	owaspSet := make(map[string]bool)
	for _, s := range steps {
		mitreSet[s.MITRETechnique] = true
		owaspSet[s.OWASPCategory] = true
	}

	score := 7.5
	sev := "high"
	if len(steps) >= 3 || hasCritical(findings) {
		score = 9.4
		sev = "critical"
	}

	return []KillChain{{
		WorkspaceID:     workspaceID,
		OperationID:     operationID,
		Title:           fmt.Sprintf("%d-Stage Multi-Hop Application Attack Path", len(steps)),
		Severity:        sev,
		CompositeScore:  score,
		MITRETechniques: sortedMapKeys(mitreSet),
		OWASPCategories: sortedMapKeys(owaspSet),
		Steps:           steps,
		NarrativeMD:     fmt.Sprintf("Correlated %d Dual-Graph findings across %d indexed surface assets into a %d-hop MITRE ATT&CK / OWASP kill-chain.", len(findings), len(assets), len(steps)),
		SourceMode:      "deterministic_graph",
	}}
}

func hasCritical(findings []graph.FindingRecord) bool {
	for _, f := range findings {
		if strings.EqualFold(f.Severity, "critical") {
			return true
		}
	}
	return false
}

func sortedMapKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func emptyStrSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
