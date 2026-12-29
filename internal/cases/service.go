// Package cases implements Atreyu's root-cause vulnerability deduplication
// ("Finding Cases"), deterministic CVSS v3.1 vector scoring, and secret-scrubbed
// OASIS SARIF v2.1.0, Markdown, and JSON assessment exports.
package cases

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	"atreyu/internal/db"
	"atreyu/internal/graph"
	"atreyu/internal/llm"
)

var (
	// Matches URLs or multi-segment URL paths (/rest/products/search, /books/v1/Alpha)
	// without mangling CWE-89 or v1/v2 tokens in titles!
	rePathParamStrip = regexp.MustCompile(`https?://[^\s]+|(/[A-Za-z0-9_\-{}.:]+){2,}`)
	reExplicitCWE    = regexp.MustCompile(`(?i)\b(CWE-\d+)\b`)
)

type Service struct {
	repo  graph.Repository
	store *db.Store
}

func NewService(repo graph.Repository, store *db.Store) *Service {
	return &Service{repo: repo, store: store}
}

type ClusterResult struct {
	CasesCreatedOrUpdated int                       `json:"cases_created_or_updated"`
	FindingsGrouped       int                       `json:"findings_grouped"`
	Cases                 []graph.FindingCaseDetail `json:"cases"`
}

func (s *Service) AutoClusterWorkspace(ctx context.Context, workspaceID string) (ClusterResult, error) {
	findings, err := s.repo.ListFindings(ctx, workspaceID, "")
	if err != nil {
		return ClusterResult{}, err
	}

	buckets := make(map[string][]graph.FindingRecord)
	for _, f := range findings {
		sig := NormalizeRootCauseKey(f.Title, f.Severity)
		buckets[sig] = append(buckets[sig], f)
	}

	var keys []string
	for k := range buckets {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var res ClusterResult
	for _, sig := range keys {
		group := buckets[sig]
		rep := group[0]
		cwe := inferCWE(rep.Title)
		score := defaultScoreForSeverity(rep.Severity)

		caseRec, err := s.repo.UpsertFindingCase(ctx, graph.FindingCaseInput{
			CaseID:        rep.CaseID,
			WorkspaceID:   workspaceID,
			Title:         cleanCaseTitle(rep.Title, len(group)),
			CWEID:         cwe,
			Severity:      rep.Severity,
			CVSSScore:     score,
			Status:        "open",
			RemediationMD: defaultRemediation(cwe),
		})
		if err != nil {
			return res, err
		}
		res.CasesCreatedOrUpdated++

		var attached []graph.FindingRecord
		for _, item := range group {
			item.CaseID = caseRec.ID
			if s.store != nil {
				_, _ = s.store.Pool.Exec(
					ctx,
					`UPDATE findings
					 SET case_id = $2
					 WHERE id = $1`,
					item.ID,
					caseRec.ID,
				)
			}
			attached = append(attached, item)
			res.FindingsGrouped++
		}

		res.Cases = append(res.Cases, graph.FindingCaseDetail{
			Case:     caseRec,
			Findings: attached,
		})
	}
	return res, nil
}

func (s *Service) ListWorkspaceCases(ctx context.Context, workspaceID string) ([]graph.FindingCaseDetail, error) {
	if s.store == nil {
		clustered, err := s.AutoClusterWorkspace(ctx, workspaceID)
		return clustered.Cases, err
	}

	rows, err := s.store.Pool.Query(
		ctx,
		`SELECT id::text
		 FROM finding_cases
		 WHERE workspace_id = $1
		 ORDER BY cvss_score DESC, created_at DESC`,
		workspaceID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}

	var out []graph.FindingCaseDetail
	for _, id := range ids {
		if d, err := s.repo.GetFindingCase(ctx, id); err == nil {
			out = append(out, d)
		}
	}
	return out, nil
}

func (s *Service) ExportSARIF(ctx context.Context, workspaceID string) ([]byte, error) {
	findings, err := s.repo.ListFindings(ctx, workspaceID, "")
	if err != nil {
		return nil, err
	}
	assets, _ := s.repo.ListAssets(ctx, workspaceID, "", "")
	assetURI := make(map[string]string, len(assets))
	for _, a := range assets {
		assetURI[a.ID] = a.CanonicalValue
	}

	type sarifRule struct {
		ID               string         `json:"id"`
		Name             string         `json:"name"`
		ShortDescription map[string]any `json:"shortDescription"`
		Properties       map[string]any `json:"properties,omitempty"`
	}
	type sarifResult struct {
		RuleID    string           `json:"ruleId"`
		Level     string           `json:"level"`
		Message   map[string]any   `json:"message"`
		Locations []map[string]any `json:"locations,omitempty"`
	}

	ruleMap := make(map[string]sarifRule)
	var results []sarifResult

	for _, f := range findings {
		cleanTitle := llm.ScrubString(f.Title)
		cleanProof := llm.ScrubString(f.ProofMarkdown)
		cwe := inferCWE(cleanTitle)
		ruleID := cwe
		if ruleID == "" {
			ruleID = "ATREYU-FINDING"
		}

		if _, exists := ruleMap[ruleID]; !exists {
			ruleMap[ruleID] = sarifRule{
				ID:               ruleID,
				Name:             cleanCaseTitle(cleanTitle, 1),
				ShortDescription: map[string]any{"text": cleanCaseTitle(cleanTitle, 1)},
				Properties: map[string]any{
					"security-severity": fmt.Sprintf("%.1f", defaultScoreForSeverity(f.Severity)),
				},
			}
		}

		uri := assetURI[f.AssetID]
		if uri == "" {
			uri = "target://workspace/" + workspaceID
		}

		results = append(results, sarifResult{
			RuleID:  ruleID,
			Level:   sarifLevel(f.Severity),
			Message: map[string]any{"text": cleanTitle + " -- " + cleanProof},
			Locations: []map[string]any{{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{"uri": uri},
				},
			}},
		})
	}

	var rules []sarifRule
	for _, r := range ruleMap {
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })

	doc := struct {
		Schema  string           `json:"$schema"`
		Version string           `json:"version"`
		Runs    []map[string]any `json:"runs"`
	}{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []map[string]any{{
			"tool": map[string]any{
				"driver": map[string]any{
					"name":            "Atreyu Autonomous Security Platform",
					"semanticVersion": "2.0.0",
					"informationUri":  "https://localhost:8787",
					"rules":           rules,
				},
			},
			"results": results,
		}},
	}

	return json.MarshalIndent(doc, "", "  ")
}

func (s *Service) ExportMarkdown(ctx context.Context, workspaceID string) (string, error) {
	findings, err := s.repo.ListFindings(ctx, workspaceID, "")
	if err != nil {
		return "", err
	}

	counts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	for _, f := range findings {
		counts[strings.ToLower(f.Severity)]++
	}

	var sb strings.Builder
	sb.WriteString("# ATREYU // SECURITY ASSESSMENT REPORT\n\n")
	sb.WriteString(fmt.Sprintf("**Generated (UTC):** `%s`  \n", time.Now().UTC().Format(time.RFC3339)))
	sb.WriteString(fmt.Sprintf("**Workspace ID:** `%s`\n\n", workspaceID))
	sb.WriteString("## BLUF Executive Summary\n\n")
	sb.WriteString(fmt.Sprintf(
		"Total Verified Findings: **%d** (`Critical: %d`, `High: %d`, `Medium: %d`, `Low: %d`, `Info: %d`).\n\n---\n\n",
		len(findings), counts["critical"], counts["high"], counts["medium"], counts["low"], counts["info"],
	))

	sb.WriteString("## Verified Findings (Credential-Redacted)\n\n")
	for i, f := range findings {
		sb.WriteString(fmt.Sprintf("### %d. [%s] %s\n", i+1, strings.ToUpper(f.Severity), llm.ScrubString(f.Title)))
		sb.WriteString(fmt.Sprintf("- **Finding ID:** `%s`\n", f.ID))
		sb.WriteString(fmt.Sprintf("- **Retest Status:** `%s`\n", f.RetestStatus))
		sb.WriteString(fmt.Sprintf("- **CWE Classification:** `%s`\n\n", inferCWE(f.Title)))
		sb.WriteString("#### Evidence & Proof\n")
		sb.WriteString(llm.ScrubString(f.ProofMarkdown) + "\n\n---\n\n")
	}
	return sb.String(), nil
}

func CalculateCVSS31(vector string) (float64, string, error) {
	v := strings.TrimSpace(vector)
	if !strings.HasPrefix(v, "CVSS:3.1/") && !strings.HasPrefix(v, "CVSS:3.0/") {
		return 0, "", errors.New("cvss: vector must start with CVSS:3.1/")
	}
	metrics := make(map[string]string)
	for _, tok := range strings.Split(v[9:], "/") {
		kv := strings.SplitN(tok, ":", 2)
		if len(kv) == 2 {
			metrics[kv[0]] = kv[1]
		}
	}

	av := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}[metrics["AV"]]
	ac := map[string]float64{"L": 0.77, "H": 0.44}[metrics["AC"]]
	ui := map[string]float64{"N": 0.85, "R": 0.62}[metrics["UI"]]
	scopeChanged := metrics["S"] == "C"

	var pr float64
	switch metrics["PR"] {
	case "N":
		pr = 0.85
	case "L":
		if scopeChanged {
			pr = 0.68
		} else {
			pr = 0.62
		}
	case "H":
		if scopeChanged {
			pr = 0.50
		} else {
			pr = 0.27
		}
	}

	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0.0}
	c, okC := cia[metrics["C"]]
	i, okI := cia[metrics["I"]]
	a, okA := cia[metrics["A"]]

	if av == 0 || ac == 0 || pr == 0 || ui == 0 || !okC || !okI || !okA || (metrics["S"] != "U" && metrics["S"] != "C") {
		return 0, "", errors.New("cvss: incomplete or invalid base metrics")
	}

	iss := 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
	var impact float64
	if !scopeChanged {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0.0, "info", nil
	}

	exploitability := 8.22 * av * ac * pr * ui
	var base float64
	if !scopeChanged {
		base = roundUp1(math.Min(impact+exploitability, 10.0))
	} else {
		base = roundUp1(math.Min(1.08*(impact+exploitability), 10.0))
	}

	return base, severityFromScore(base), nil
}

func roundUp1(val float64) float64 {
	intInput := math.Round(val * 100000.0)
	if int64(intInput)%10000 == 0 {
		return intInput / 100000.0
	}
	return (math.Floor(intInput/10000.0) + 1.0) / 10.0
}

func severityFromScore(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	case score > 0.0:
		return "low"
	default:
		return "info"
	}
}

func NormalizeRootCauseKey(title, severity string) string {
	cwe := inferCWE(title)
	lower := strings.ToLower(strings.TrimSpace(title))
	stripped := rePathParamStrip.ReplaceAllString(lower, "{endpoint}")
	return strings.ToLower(severity) + "::" + cwe + "::" + strings.Join(strings.Fields(stripped), " ")
}

func cleanCaseTitle(title string, count int) string {
	if count <= 1 {
		return strings.TrimSpace(title)
	}
	cleaned := strings.TrimSpace(rePathParamStrip.ReplaceAllString(title, "(Multiple Endpoints)"))
	if cleaned == "" {
		return title
	}
	return cleaned
}

func inferCWE(title string) string {
	// 1. Always preserve explicit CWE-XXX tags emitted by Atreyu's v2.0 engines!
	if m := reExplicitCWE.FindStringSubmatch(title); len(m) > 1 {
		return strings.ToUpper(m[1])
	}
	lower := strings.ToLower(title)
	switch {
	case strings.Contains(lower, "sql"):
		return "CWE-89"
	case strings.Contains(lower, "xss") || strings.Contains(lower, "cross-site scripting"):
		return "CWE-79"
	case strings.Contains(lower, "ssrf") || strings.Contains(lower, "out-of-band"):
		return "CWE-918"
	case strings.Contains(lower, "bola") || strings.Contains(lower, "idor"):
		return "CWE-639"
	case strings.Contains(lower, "race") || strings.Contains(lower, "concurrency"):
		return "CWE-362"
	case strings.Contains(lower, "jwt") || strings.Contains(lower, "signature"):
		return "CWE-347"
	case strings.Contains(lower, "httponly") || strings.Contains(lower, "cookie"):
		return "CWE-1004"
	case strings.Contains(lower, "access control") || strings.Contains(lower, "auth"):
		return "CWE-284"
	case strings.Contains(lower, "path traversal") || strings.Contains(lower, "lfi"):
		return "CWE-22"
	default:
		return "CWE-200"
	}
}

func defaultScoreForSeverity(sev string) float64 {
	switch strings.ToLower(sev) {
	case "critical":
		return 9.8
	case "high":
		return 8.1
	case "medium":
		return 5.5
	case "low":
		return 3.1
	default:
		return 0.0
	}
}

func defaultRemediation(cwe string) string {
	switch cwe {
	case "CWE-89":
		return "Use strictly parameterized prepared statements across all database queries."
	case "CWE-79":
		return "Apply context-aware output encoding and enforce a strict Content-Security-Policy."
	case "CWE-918":
		return "Validate destination IPs at socket connect time and block RFC1918/link-local ranges."
	case "CWE-639", "CWE-284", "CWE-306":
		return "Enforce server-side object and function ownership checks against the authenticated principal."
	case "CWE-347", "CWE-345", "CWE-613":
		return "Reject unsigned ('alg: none') JWTs, pin expected verification keys, and enforce short 'exp' lifetimes."
	case "CWE-1004", "CWE-1275":
		return "Set HttpOnly, Secure, and SameSite=Lax|Strict attributes on all session cookies."
	case "CWE-362":
		return "Use atomic database row locking (SELECT FOR UPDATE) or idempotency keys on state-changing operations."
	default:
		return "Enforce least-privilege access controls and validate untrusted inputs against strict schemas."
	}
}

func sarifLevel(sev string) string {
	switch strings.ToLower(sev) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}
