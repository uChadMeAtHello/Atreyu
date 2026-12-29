// Package recon implements Atreyu v2.0 Phase 9: Passive Attack-Surface Unpacking
// (SPA JavaScript bundles, Source Maps, OpenAPI v2/v3 specs, GraphQL schemas)
// and Passive Cryptographic/Session Auditing (JWT alg:none & header injection,
// insecure Set-Cookie flags, and leaked secrets in client bundles).
//
// Security Invariants:
//   1. 100% Go stdlib (RE2 linear-time regexes -- immune to target ReDoS payloads).
//   2. Any secret detected in a response body is immediately masked via
//      llm.ScrubString before persistence so raw credentials never leak into findings.
package recon

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"atreyu/internal/db"
	"atreyu/internal/llm"
)

const maxInspectBytes = 512 * 1024 // 512 KiB inspection ceiling per payload

var (
	// Matches relative API, REST, GraphQL, admin, internal, and debug routes inside JS/JSON/HTML
	reHiddenRoutes = regexp.MustCompile(`["'` + "`" + `](/(?:api|rest|graphql|v[1-9]|admin|internal|debug|metrics|swagger|openapi|ftp|auth|oauth)(?:/[A-Za-z0-9_\-{}.:]+){0,8})["'` + "`" + `]`)

	// Matches JWT three-segment Base64URL tokens
	reJWT = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*`)

	// Matches accidentally exposed cloud/API credentials or private keys in client bundles
	reAWSKey     = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	rePrivatePEM = regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)
	reVendorKey  = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_\-]{20,}|AIza[0-9A-Za-z_\-]{35})\b`)

	sessionCookieNames = []string{"session", "sess", "sid", "phpsessid", "jsessionid", "jwt", "token", "auth", "connect.sid"}
)

// ExchangeInput provides normalized metadata and raw payloads from an HTTP exchange.
type ExchangeInput struct {
	Scheme           string
	Host             string
	Port             int
	Path             string
	RawRequest       []byte
	RawResponse      []byte
	SensitiveHeaders map[string]string
}

// DiscoveredEndpoint represents a normalized URL unpacked from JS, OpenAPI, or GraphQL.
type DiscoveredEndpoint struct {
	CanonicalURL string `json:"canonical_url"`
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Source       string `json:"source"`
}

// PassiveFinding represents a deterministic security weakness identified passively.
type PassiveFinding struct {
	Title         string `json:"title"`
	Severity      string `json:"severity"`
	CWE           string `json:"cwe"`
	ProofMarkdown string `json:"proof_markdown"`
}

// AnalysisResult aggregates unpacked endpoints and passive security findings.
type AnalysisResult struct {
	Endpoints []DiscoveredEndpoint `json:"endpoints"`
	Findings  []PassiveFinding     `json:"findings"`
}

// AnalyzeExchange runs passive route extraction and token/cookie/secret auditing.
func AnalyzeExchange(in ExchangeInput) AnalysisResult {
	scheme := strings.ToLower(strings.TrimSpace(in.Scheme))
	if scheme == "" {
		scheme = "http"
	}
	host := strings.ToLower(strings.TrimSpace(in.Host))
	port := in.Port
	if port <= 0 {
		if scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	}

	reqSample := boundBytes(in.RawRequest)
	respSample := boundBytes(in.RawResponse)
	respBody := extractHTTPBody(respSample)

	seenPaths := make(map[string]string) // path -> source

	// 1. Extract routes from OpenAPI / Swagger JSON if applicable
	for _, p := range extractOpenAPIPaths(respBody) {
		seenPaths[p] = "openapi_spec"
	}

	// 2. Extract GraphQL query/mutation operations from introspection responses
	for _, op := range extractGraphQLFields(respBody) {
		seenPaths["/graphql#"+op] = "graphql_introspection"
	}

	// 3. Extract hidden SPA / JS / JSON routes via RE2 linear-time regex
	for _, m := range reHiddenRoutes.FindAllStringSubmatch(respSample, 200) {
		if len(m) > 1 {
			clean := sanitizeExtractedPath(m[1])
			if clean != "" {
				if _, exists := seenPaths[clean]; !exists {
					seenPaths[clean] = "js_bundle_unpacker"
				}
			}
		}
	}

	var endpoints []DiscoveredEndpoint
	if host != "" {
		origin := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, strconv.Itoa(port)))
		var sortedPaths []string
		for p := range seenPaths {
			sortedPaths = append(sortedPaths, p)
		}
		sort.Strings(sortedPaths)
		for _, p := range sortedPaths {
			endpoints = append(endpoints, DiscoveredEndpoint{
				CanonicalURL: origin + p,
				Host:         host,
				Port:         port,
				Source:       seenPaths[p],
			})
		}
	}

	// 4. Passive Security Auditing (JWTs, Cookies, Client-Bundle Secrets)
	var findings []PassiveFinding
	seenFindingTitles := make(map[string]bool)
	addFinding := func(f PassiveFinding) {
		if !seenFindingTitles[f.Title] {
			seenFindingTitles[f.Title] = true
			findings = append(findings, f)
		}
	}

	// 4A. Inspect JWTs across sensitive headers, request, and response
	var jwtCorpus strings.Builder
	jwtCorpus.WriteString(reqSample)
	jwtCorpus.WriteByte('\n')
	jwtCorpus.WriteString(respSample)
	for _, hv := range in.SensitiveHeaders {
		jwtCorpus.WriteByte('\n')
		jwtCorpus.WriteString(hv)
	}
	for _, tok := range reJWT.FindAllString(jwtCorpus.String(), 25) {
		for _, f := range auditJWT(tok, in.Path) {
			addFinding(f)
		}
	}

	// 4B. Inspect Set-Cookie headers (both in raw headers and separated sensitive map)
	for k, v := range in.SensitiveHeaders {
		if strings.HasSuffix(strings.ToLower(k), "set-cookie") {
			for _, f := range auditSetCookie(v, in.Path) {
				addFinding(f)
			}
		}
	}
	for _, line := range strings.Split(respSample, "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "set-cookie:") {
			val := strings.TrimSpace(line[len("set-cookie:"):])
			if !strings.Contains(val, "[ENCRYPTED_AT_REST]") {
				for _, f := range auditSetCookie(val, in.Path) {
					addFinding(f)
				}
			}
		}
	}

	// 4C. Scan response body for leaked secrets (masked before reporting!)
	for _, f := range auditLeakedSecrets(respBody, in.Path) {
		addFinding(f)
	}

	return AnalysisResult{
		Endpoints: endpoints,
		Findings:  findings,
	}
}

func extractOpenAPIPaths(body string) []string {
	trimmed := strings.TrimSpace(body)
	if !strings.HasPrefix(trimmed, "{") || (!strings.Contains(trimmed, `"openapi"`) && !strings.Contains(trimmed, `"swagger"`)) {
		return nil
	}
	var spec struct {
		Paths map[string]any `json:"paths"`
	}
	if json.Unmarshal([]byte(trimmed), &spec) != nil || len(spec.Paths) == 0 {
		return nil
	}
	var out []string
	for p := range spec.Paths {
		if clean := sanitizeExtractedPath(p); clean != "" {
			out = append(out, clean)
		}
	}
	return out
}

func extractGraphQLFields(body string) []string {
	trimmed := strings.TrimSpace(body)
	if !strings.HasPrefix(trimmed, "{") || !strings.Contains(trimmed, `"__schema"`) {
		return nil
	}
	var doc struct {
		Data struct {
			Schema struct {
				Types []struct {
					Name   string `json:"name"`
					Fields []struct {
						Name string `json:"name"`
					} `json:"fields"`
				} `json:"types"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if json.Unmarshal([]byte(trimmed), &doc) != nil {
		return nil
	}
	var out []string
	for _, t := range doc.Data.Schema.Types {
		if t.Name == "Query" || t.Name == "Mutation" {
			for _, f := range t.Fields {
				if f.Name != "" && !strings.HasPrefix(f.Name, "__") {
					out = append(out, t.Name+"."+f.Name)
				}
			}
		}
	}
	return out
}

func auditJWT(rawToken, endpointPath string) []PassiveFinding {
	parts := strings.Split(rawToken, ".")
	if len(parts) < 2 {
		return nil
	}
	hdrBytes, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	payBytes, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	if err1 != nil || err2 != nil {
		return nil
	}

	var hdr map[string]any
	var claims map[string]any
	if json.Unmarshal(hdrBytes, &hdr) != nil || json.Unmarshal(payBytes, &claims) != nil {
		return nil
	}

	loc := endpointPath
	if loc == "" {
		loc = "/"
	}

	var out []PassiveFinding
	alg, _ := hdr["alg"].(string)
	if strings.EqualFold(strings.TrimSpace(alg), "none") || strings.TrimSpace(alg) == "" {
		out = append(out, PassiveFinding{
			Title:         "CWE-347 Unsigned JWT ('alg: none') Detected in Traffic",
			Severity:      "critical",
			CWE:           "CWE-347",
			ProofMarkdown: fmt.Sprintf("Passive JWT auditor observed token with `alg=%q` on `%s`. Header keys: `%v` (raw token redacted).", alg, loc, mapKeys(hdr)),
		})
	}

	if _, hasJKU := hdr["jku"]; hasJKU {
		out = append(out, PassiveFinding{
			Title:         "CWE-345 JWT Dynamic Key URL ('jku') Header Present",
			Severity:      "medium",
			CWE:           "CWE-345",
			ProofMarkdown: fmt.Sprintf("JWT on `%s` includes `jku` header parameter; verify strict server-side JWK URL allowlisting to prevent key spoofing.", loc),
		})
	}
	if kid, ok := hdr["kid"].(string); ok && strings.Contains(kid, "..") {
		out = append(out, PassiveFinding{
			Title:         "CWE-22 Suspicious Path Traversal Sequence in JWT 'kid' Header",
			Severity:      "high",
			CWE:           "CWE-22",
			ProofMarkdown: fmt.Sprintf("JWT `kid` header on `%s` contains directory traversal characters.", loc),
		})
	}
	if _, hasExp := claims["exp"]; !hasExp {
		out = append(out, PassiveFinding{
			Title:         "CWE-613 Non-Expiring JWT Token Missing 'exp' Claim",
			Severity:      "low",
			CWE:           "CWE-613",
			ProofMarkdown: fmt.Sprintf("JWT observed on `%s` omits standard `exp` expiration claim. Claim keys present: `%v`.", loc, mapKeys(claims)),
		})
	}
	return out
}

func auditSetCookie(rawCookie, endpointPath string) []PassiveFinding {
	segments := strings.Split(rawCookie, ";")
	if len(segments) == 0 {
		return nil
	}
	nameVal := strings.SplitN(strings.TrimSpace(segments[0]), "=", 2)
	cookieName := strings.ToLower(strings.TrimSpace(nameVal[0]))
	if !isSessionLikeCookie(cookieName) {
		return nil
	}

	lowerAll := strings.ToLower(rawCookie)
	loc := endpointPath
	if loc == "" {
		loc = "/"
	}

	var out []PassiveFinding
	if !strings.Contains(lowerAll, "httponly") {
		out = append(out, PassiveFinding{
			Title:         fmt.Sprintf("CWE-1004 Session Cookie '%s' Missing HttpOnly Flag", nameVal[0]),
			Severity:      "medium",
			CWE:           "CWE-1004",
			ProofMarkdown: fmt.Sprintf("Session cookie `%s` set on `%s` lacks the `HttpOnly` attribute, exposing session identifiers to XSS theft.", nameVal[0], loc),
		})
	}
	if !strings.Contains(lowerAll, "samesite") {
		out = append(out, PassiveFinding{
			Title:         fmt.Sprintf("CWE-1275 Session Cookie '%s' Missing SameSite Attribute", nameVal[0]),
			Severity:      "low",
			CWE:           "CWE-1275",
			ProofMarkdown: fmt.Sprintf("Session cookie `%s` set on `%s` omits explicit `SameSite=Lax|Strict` CSRF protection.", nameVal[0], loc),
		})
	}
	return out
}

func auditLeakedSecrets(body, endpointPath string) []PassiveFinding {
	loc := endpointPath
	if loc == "" {
		loc = "/"
	}
	var out []PassiveFinding

	if m := reAWSKey.FindString(body); m != "" {
		masked := m[:6] + "...[REDACTED]"
		out = append(out, PassiveFinding{
			Title:         "CWE-798 Exposed AWS Access Key ID in Response Body",
			Severity:      "high",
			CWE:           "CWE-798",
			ProofMarkdown: fmt.Sprintf("Passive bundle scanner detected hardcoded AWS Access Key prefix `%s` in response from `%s`.", masked, loc),
		})
	}
	if rePrivatePEM.MatchString(body) {
		out = append(out, PassiveFinding{
			Title:         "CWE-798 Exposed Private Cryptographic Key Block in Response Body",
			Severity:      "critical",
			CWE:           "CWE-798",
			ProofMarkdown: fmt.Sprintf("Response body on `%s` contains a PEM private key header (`BEGIN ... PRIVATE KEY`).", loc),
		})
	}
	if m := reVendorKey.FindString(body); m != "" {
		out = append(out, PassiveFinding{
			Title:         "CWE-798 Exposed Third-Party API Secret Key in Client Bundle",
			Severity:      "high",
			CWE:           "CWE-798",
			ProofMarkdown: fmt.Sprintf("Detected hardcoded API credential pattern (%s) inside response from `%s`.", llm.ScrubString(m), loc),
		})
	}
	return out
}

// AnalyzeAndPersistPG executes passive analysis and idempotently upserts discovered
// endpoints into assets and deduplicated passive findings into the active operation.
func AnalyzeAndPersistPG(
	ctx context.Context,
	store *db.Store,
	workspaceID, operationID, trafficRecordID string,
	in ExchangeInput,
) (AnalysisResult, error) {
	res := AnalyzeExchange(in)
	if store == nil || workspaceID == "" {
		return res, nil
	}

	// 1. Upsert unpacked SPA / OpenAPI / GraphQL endpoints into Global Asset Graph
	for _, ep := range res.Endpoints {
		fpBytes, _ := json.Marshal(map[string]any{"discovered_by": ep.Source})
		_, _ = store.Pool.Exec(
			ctx,
			`INSERT INTO assets (workspace_id, asset_type, canonical_value, host, port, fingerprint_json)
			 VALUES (
			     $1,
			     'endpoint',
			     $2,
			     $3,
			     $4,
			     $5::jsonb
			 )
			 ON CONFLICT (workspace_id, asset_type, canonical_value) DO NOTHING`,
			workspaceID,
			ep.CanonicalURL,
			ep.Host,
			ep.Port,
			string(fpBytes),
		)
	}

	// 2. Resolve target operation (use active/latest workspace operation if unset)
	opID := strings.TrimSpace(operationID)
	if opID == "" {
		_ = store.Pool.QueryRow(
			ctx,
			`SELECT id::text FROM operations WHERE workspace_id = $1 ORDER BY created_at DESC LIMIT 1`,
			workspaceID,
		).Scan(&opID)
	}
	if opID == "" || len(res.Findings) == 0 {
		return res, nil
	}

	var trPtr *string
	if strings.TrimSpace(trafficRecordID) != "" {
		trPtr = &trafficRecordID
	}

	for _, f := range res.Findings {
		var existing int
		_ = store.Pool.QueryRow(
			ctx,
			`SELECT COUNT(*) FROM findings WHERE operation_id = $1 AND title = $2`,
			opID,
			f.Title,
		).Scan(&existing)
		if existing > 0 {
			continue
		}

		var nodeID string
		_ = store.Pool.QueryRow(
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
			f.Title,
			f.ProofMarkdown,
		).Scan(&nodeID)

		var nodePtr *string
		if nodeID != "" {
			nodePtr = &nodeID
		}

		_, _ = store.Pool.Exec(
			ctx,
			`INSERT INTO findings (operation_id, exploration_node_id, traffic_record_id, title, severity, proof_markdown)
			 VALUES (
			     $1,
			     $2,
			     $3,
			     $4,
			     $5,
			     $6
			 )`,
			opID,
			nodePtr,
			trPtr,
			f.Title,
			f.Severity,
			f.ProofMarkdown,
		)
	}

	return res, nil
}

func boundBytes(b []byte) string {
	if len(b) > maxInspectBytes {
		return string(b[:maxInspectBytes])
	}
	return string(b)
}

func extractHTTPBody(rawHTTP string) string {
	if idx := strings.Index(rawHTTP, "\r\n\r\n"); idx >= 0 {
		return rawHTTP[idx+4:]
	}
	if idx := strings.Index(rawHTTP, "\n\n"); idx >= 0 {
		return rawHTTP[idx+2:]
	}
	return rawHTTP
}

func sanitizeExtractedPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "//") {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Path == "" {
		return ""
	}
	// Skip static image/font extensions
	lower := strings.ToLower(u.Path)
	for _, ext := range []string{".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2", ".ico", ".css"} {
		if strings.HasSuffix(lower, ext) {
			return ""
		}
	}
	return u.Path
}

func isSessionLikeCookie(lowerName string) bool {
	for _, hint := range sessionCookieNames {
		if strings.Contains(lowerName, hint) {
			return true
		}
	}
	return false
}

func mapKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
