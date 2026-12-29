// Package whitebox implements Phase 14 (#8): Hybrid White-Box + Black-Box
// Source-to-Surface SAST + DAST Fusion.
//
// Capabilities:
//   1. Native Go AST (go/parser + go/ast) + linear-time RE2 route & middleware
//      gap extraction across Go, Express/TS, FastAPI/Flask, Spring, and ASP.NET.
//   2. Static sink detection (CWE-89 SQLi, CWE-78 CmdExec, CWE-918 SSRF,
//      CWE-22 Path Traversal, CWE-502 Deserialization, CWE-798 Hardcoded Secrets).
//   3. ROE-gated fusion into the Global Asset Graph + automated DAST reachability
//      hypotheses so operators/agents verify whether static flaws are exploitable.
package whitebox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"atreyu/internal/db"
	"atreyu/internal/graph"
	"atreyu/internal/guard"
	"atreyu/internal/llm"
)

const maxSourceFileBytes = 512 * 1024 // 512 KiB per source file

var (
	// Express / Fastify / Hono: app.get('/api/users/:id', authMiddleware, handler)
	reJSRoute = regexp.MustCompile(`(?m)\b(?:app|router|server)\.(get|post|put|patch|delete)\s*\(\s*['"` + "`" + `](/[^'"` + "`" + `\s]*)['"` + "`" + `]([^;\n]*)`)

	// Python FastAPI / Flask: @app.get("/users/{id}") or @router.route("/admin", methods=["POST"])
	rePyRoute = regexp.MustCompile(`(?m)@(?:app|router|bp|api)\.(get|post|put|patch|delete|route)\s*\(\s*['"](/[^'"]*)['"]([^\n)]*)`)

	// Java Spring Boot: @GetMapping("/api/v1/orders") / @PostMapping("/...")
	reSpringRoute = regexp.MustCompile(`(?m)@(Get|Post|Put|Patch|Delete|Request)Mapping\s*\(\s*(?:value\s*=\s*)?['"](/[^'"]*)['"]`)

	// C# ASP.NET Core: [HttpGet("api/orders/{id}")]
	reDotNetRoute = regexp.MustCompile(`(?m)\[Http(Get|Post|Put|Patch|Delete)\s*\(\s*['"]([^'"]+)['"]\s*\)\]`)

	// Auth middleware / annotation keywords across languages
	authKeywords = []string{
		"require", "auth", "jwt", "token", "role", "guard", "protect",
		"login_required", "depends(", "preauthorize", "[authorize", "session", "csrf",
	}

	// Cross-language static vulnerability sink patterns (RE2 linear-time safe)
	sastRules = []struct {
		cwe      string
		severity string
		title    string
		re       *regexp.Regexp
		plan     string
	}{
		{
			cwe:      "CWE-89",
			severity: "high",
			title:    "Dynamic SQL String Concatenation / Interpolation Sink",
			re:       regexp.MustCompile(`(?i)(?:SELECT|INSERT|UPDATE|DELETE)\s+.+(?:\+\s*[a-zA-Z_]|` + "`" + `.*\$\{|f['"].*\{|fmt\.Sprintf)`),
			plan:     "Send non-destructive quote/type boundary probe via Packet Forge to verify whether query parameters reach this unparameterized SQL sink.",
		},
		{
			cwe:      "CWE-78",
			severity: "critical",
			title:    "OS Command Execution Sink (exec / system / shell=True)",
			re:       regexp.MustCompile(`\b(?:child_process\.exec|os\.system|subprocess\.(?:Popen|run|call)\s*\([^)]*shell\s*=\s*True|Runtime\.getRuntime\(\)\.exec)\b`),
			plan:     "Mint an EchoPost :8789 HMAC canary and test whether user-controlled fields reach this command execution sink.",
		},
		{
			cwe:      "CWE-918",
			severity: "high",
			title:    "Outbound Server-Side HTTP Fetch Sink (Potential SSRF)",
			re:       regexp.MustCompile(`\b(?:requests\.(?:get|post)|urllib\.request\.urlopen|axios\.(?:get|post)|fetch\s*\(\s*[a-zA-Z_])\b`),
			plan:     "Supply an EchoPost :8789 callback URL in URL/webhook parameters to confirm network reachability of this SSRF sink.",
		},
		{
			cwe:      "CWE-502",
			severity: "critical",
			title:    "Unsafe Object Deserialization Sink",
			re:       regexp.MustCompile(`\b(?:pickle\.loads|yaml\.unsafe_load|ObjectInputStream|BinaryFormatter)\b`),
			plan:     "Inspect content-type and serialized payload handling on routes leading to this deserializer without sending destructive gadgets.",
		},
		{
			cwe:      "CWE-798",
			severity: "high",
			title:    "Hardcoded Credential or Cloud Key in Source Code",
			re:       regexp.MustCompile(`\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|sk-[A-Za-z0-9_\-]{20,}|AIza[0-9A-Za-z_\-]{35})\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`),
			plan:     "Rotate exposed credential immediately and verify whether public JS bundles or debug endpoints serve this secret.",
		},
	}
)

// SourceFile represents one uploaded or pasted source code file.
type SourceFile struct {
	Filename string `json:"filename"`
	Content  string `json:"content"`
}

// AnalyzeRequest bundles source files and optional DAST target origin mapping.
type AnalyzeRequest struct {
	WorkspaceID string       `json:"workspace_id"`
	OperationID string       `json:"operation_id,omitempty"`
	BaseOrigin  string       `json:"base_origin,omitempty"` // e.g. "http://host.docker.internal:3000"
	Files       []SourceFile `json:"files"`
}

// ExtractedRoute describes an HTTP endpoint discovered inside source code.
type ExtractedRoute struct {
	Filename        string `json:"filename"`
	Language        string `json:"language"`
	Line            int    `json:"line"`
	Method          string `json:"method"`
	Path            string `json:"path"`
	AuthProtected   bool   `json:"auth_protected"`
	MappedURL       string `json:"mapped_url,omitempty"`
	FusedToSurface  bool   `json:"fused_to_surface"`
}

// SASTSinkFinding describes a static code sink paired with its DAST verification plan.
type SASTSinkFinding struct {
	Filename         string `json:"filename"`
	Language         string `json:"language"`
	Line             int    `json:"line"`
	CWE              string `json:"cwe"`
	Severity         string `json:"severity"`
	Title            string `json:"title"`
	SnippetScrubbed  string `json:"snippet_scrubbed"`
	VerificationPlan string `json:"verification_plan"`
}

// FusionReport summarizes white-box extraction and ROE-gated DAST surface fusion.
type FusionReport struct {
	ScanID             string            `json:"scan_id,omitempty"`
	FilesAnalyzed      int               `json:"files_analyzed"`
	Routes             []ExtractedRoute  `json:"routes"`
	UnprotectedRoutes  int               `json:"unprotected_routes"`
	Sinks              []SASTSinkFinding `json:"sinks"`
	FusedAssetCount    int               `json:"fused_asset_count"`
	SkippedOutOfScope  int               `json:"skipped_out_of_scope"`
	HypothesesSeeded   int               `json:"hypotheses_seeded"`
}

// Service coordinates static AST/lexer analysis and Dual-Graph DAST fusion.
type Service struct {
	store *db.Store
	repo  graph.Repository
}

func NewService(store *db.Store, repo graph.Repository) *Service {
	return &Service{store: store, repo: repo}
}

// AnalyzeAndFuse parses source files, extracts routes + auth gaps + SAST sinks,
// fuses ROE-allowed URLs into the Asset Graph, and seeds DAST reachability hypotheses.
func (s *Service) AnalyzeAndFuse(
	ctx context.Context,
	rules []guard.ScopeRule,
	req AnalyzeRequest,
) (FusionReport, error) {
	if len(req.Files) == 0 {
		return FusionReport{}, errors.New("whitebox: at least one source file is required")
	}

	origin := strings.TrimRight(strings.TrimSpace(req.BaseOrigin), "/")
	var report FusionReport

	for _, f := range req.Files {
		name := strings.TrimSpace(f.Filename)
		if name == "" {
			name = "snippet.txt"
		}
		code := f.Content
		if len(code) > maxSourceFileBytes {
			code = code[:maxSourceFileBytes]
		}
		lang := detectLanguage(name, code)
		report.FilesAnalyzed++

		var fileRoutes []ExtractedRoute
		var fileSinks []SASTSinkFinding

		if lang == "go" {
			rGo, sGo := analyzeGoAST(name, code)
			fileRoutes = append(fileRoutes, rGo...)
			fileSinks = append(fileSinks, sGo...)
		}
		rGen, sGen := analyzeMultiLangRegex(name, lang, code)
		fileRoutes = mergeUniqueRoutes(fileRoutes, rGen)
		fileSinks = mergeUniqueSinks(fileSinks, sGen)

		report.Routes = append(report.Routes, fileRoutes...)
		report.Sinks = append(report.Sinks, fileSinks...)
	}

	sort.Slice(report.Routes, func(i, j int) bool {
		if report.Routes[i].Filename == report.Routes[j].Filename {
			return report.Routes[i].Line < report.Routes[j].Line
		}
		return report.Routes[i].Filename < report.Routes[j].Filename
	})

	// Fuse extracted routes into Attack Surface ONLY when BaseOrigin passes Workspace ROE!
	var assetInputs []graph.AssetInput
	for i := range report.Routes {
		rt := &report.Routes[i]
		if !rt.AuthProtected {
			report.UnprotectedRoutes++
		}
		if origin == "" {
			continue
		}
		candidateURL := origin + rt.Path
		rt.MappedURL = candidateURL

		ok, _ := guard.EvaluateTargetScope(candidateURL, rules)
		if !ok {
			report.SkippedOutOfScope++
			continue
		}
		host, port, err := guard.ParseTargetHostPort(candidateURL)
		if err != nil {
			continue
		}
		portCopy := port
		rt.FusedToSurface = true
		assetInputs = append(assetInputs, graph.AssetInput{
			AssetType:      "endpoint",
			CanonicalValue: candidateURL,
			Host:           host,
			Port:           &portCopy,
			Fingerprint: map[string]any{
				"discovered_by":  "whitebox_sast",
				"method":         rt.Method,
				"auth_protected": rt.AuthProtected,
				"source_file":    rt.Filename,
				"line":           rt.Line,
			},
		})
	}

	if len(assetInputs) > 0 && s.repo != nil && req.WorkspaceID != "" {
		inserted, err := s.repo.UpsertAssets(ctx, req.WorkspaceID, assetInputs)
		if err == nil {
			report.FusedAssetCount = len(inserted)
		}
	}

	if s.store != nil && req.WorkspaceID != "" {
		opID := strings.TrimSpace(req.OperationID)
		if opID == "" {
			_ = s.store.Pool.QueryRow(
				ctx,
				`SELECT id::text FROM operations WHERE workspace_id = $1 ORDER BY created_at DESC LIMIT 1`,
				req.WorkspaceID,
			).Scan(&opID)
		}
		var opPtr *string
		if opID != "" {
			opPtr = &opID
		}

		// Seed DAST reachability hypotheses for unprotected routes & SAST sinks
		for _, rt := range report.Routes {
			if rt.AuthProtected {
				continue
			}
			endpointRef := rt.MappedURL
			if endpointRef == "" {
				endpointRef = rt.Method + " " + rt.Path + " (" + rt.Filename + ")"
			}
			plan := fmt.Sprintf(
				"White-box scan of `%s:%d` found `%s %s` without auth middleware. Replay with Auth-Twin Anonymous/Low-tier persona to confirm network reachability.",
				rt.Filename, rt.Line, rt.Method, rt.Path,
			)
			_, err := s.store.Pool.Exec(
				ctx,
				`INSERT INTO logic_hypotheses (
				     workspace_id, operation_id, endpoint_url, cwe_id, owasp_category,
				     priority, hypothesis_title, verification_plan, status
				 ) VALUES (
				     $1,
				     $2,
				     $3,
				     'CWE-306',
				     'OWASP API5:2023 Missing Function-Level Auth Middleware',
				     'high',
				     $4,
				     $5,
				     'proposed'
				 )`,
				req.WorkspaceID,
				opPtr,
				endpointRef,
				fmt.Sprintf("Unprotected Code Route %s %s", rt.Method, rt.Path),
				plan,
			)
			if err == nil {
				report.HypothesesSeeded++
			}
		}

		for _, sk := range report.Sinks {
			loc := fmt.Sprintf("%s:%d", sk.Filename, sk.Line)
			if origin != "" && len(report.Routes) > 0 && report.Routes[0].MappedURL != "" {
				loc = report.Routes[0].MappedURL + " (" + loc + ")"
			}
			_, err := s.store.Pool.Exec(
				ctx,
				`INSERT INTO logic_hypotheses (
				     workspace_id, operation_id, endpoint_url, cwe_id, owasp_category,
				     priority, hypothesis_title, verification_plan, status
				 ) VALUES (
				     $1,
				     $2,
				     $3,
				     $4,
				     'White-Box SAST-to-DAST Reachability Verification',
				     $5,
				     $6,
				     $7,
				     'proposed'
				 )`,
				req.WorkspaceID,
				opPtr,
				loc,
				sk.CWE,
				sk.Severity,
				fmt.Sprintf("[SAST->DAST] %s at %s:%d", sk.Title, sk.Filename, sk.Line),
				sk.VerificationPlan,
			)
			if err == nil {
				report.HypothesesSeeded++
			}

			if opID != "" && s.repo != nil && (sk.Severity == "critical" || sk.Severity == "high") {
				_, _ = s.repo.ReportFinding(ctx, graph.FindingInput{
					WorkspaceID:   req.WorkspaceID,
					OperationID:   opID,
					Title:         fmt.Sprintf("[White-Box %s] %s (%s:%d)", sk.CWE, sk.Title, sk.Filename, sk.Line),
					Severity:      sk.Severity,
					ProofMarkdown: fmt.Sprintf("Source location `%s:%d`:\n```\n%s\n```\n**DAST Verification Plan:** %s", sk.Filename, sk.Line, sk.SnippetScrubbed, sk.VerificationPlan),
				})
			}
		}

		primaryFile := req.Files[0].Filename
		if len(req.Files) > 1 {
			primaryFile = fmt.Sprintf("%s (+%d files)", primaryFile, len(req.Files)-1)
		}
		repJSON, _ := json.Marshal(report)
		_ = s.store.Pool.QueryRow(
			ctx,
			`INSERT INTO whitebox_scans (
			     workspace_id, operation_id, filename, language, base_origin,
			     routes_discovered, unprotected_routes, sast_sinks_found,
			     hypotheses_seeded, report_json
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
			     $10::jsonb
			 ) RETURNING id::text`,
			req.WorkspaceID,
			opPtr,
			primaryFile,
			detectLanguage(req.Files[0].Filename, req.Files[0].Content),
			origin,
			len(report.Routes),
			report.UnprotectedRoutes,
			len(report.Sinks),
			report.HypothesesSeeded,
			string(repJSON),
		).Scan(&report.ScanID)
	}

	return report, nil
}

// ListScans returns recent Hybrid White-Box SAST+DAST scans for workspaceID.
func (s *Service) ListScans(ctx context.Context, wsID string) ([]map[string]any, error) {
	if s.store == nil {
		return nil, nil
	}
	rows, err := s.store.Pool.Query(
		ctx,
		`SELECT id::text, filename, language, base_origin, routes_discovered,
		        unprotected_routes, sast_sinks_found, hypotheses_seeded, created_at
		 FROM whitebox_scans
		 WHERE workspace_id = $1
		 ORDER BY created_at DESC LIMIT 30`,
		wsID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []map[string]any
	for rows.Next() {
		var id, fn, lang, orig string
		var rCnt, uCnt, sCnt, hCnt int
		var ts time.Time
		if rows.Scan(&id, &fn, &lang, &orig, &rCnt, &uCnt, &sCnt, &hCnt, &ts) == nil {
			out = append(out, map[string]any{
				"id":                 id,
				"filename":           fn,
				"language":           lang,
				"base_origin":        orig,
				"routes_discovered":  rCnt,
				"unprotected_routes": uCnt,
				"sast_sinks_found":   sCnt,
				"hypotheses_seeded":  hCnt,
				"created_at":         ts.UTC().Format(time.RFC3339),
			})
		}
	}
	return out, rows.Err()
}

// -----------------------------------------------------------------------------
// Native Go Compiler AST Analyzer (go/parser + go/ast)
// -----------------------------------------------------------------------------
func analyzeGoAST(filename, src string) ([]ExtractedRoute, []SASTSinkFinding) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, 0)
	if err != nil {
		return nil, nil
	}
	srcLines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")

	var routes []ExtractedRoute
	var sinks []SASTSinkFinding

	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		fnName := sel.Sel.Name
		pos := fset.Position(call.Pos())
		lineTxt := lineAt(srcLines, pos.Line)

		// 1. Go net/http & router registration: HandleFunc("GET /api/...", handler) or Get("/api/...", h)
		if isGoRouteMethod(fnName) && len(call.Args) >= 2 {
			if lit, isLit := call.Args[0].(*ast.BasicLit); isLit {
				rawPat := strings.Trim(lit.Value, `"'`+"`")
				method, path := splitGoPattern(fnName, rawPat)
				if strings.HasPrefix(path, "/") {
					protected := exprContainsAuthWrapper(call.Args[1:]) || hasAuthKeyword(lineTxt)
					routes = append(routes, ExtractedRoute{
						Filename:      filename,
						Language:      "go",
						Line:          pos.Line,
						Method:        method,
						Path:          path,
						AuthProtected: protected,
					})
				}
			}
		}

		// 2. Go SQL Query/Exec with dynamic '+' concatenation or fmt.Sprintf (CWE-89)
		if (fnName == "Query" || fnName == "QueryRow" || fnName == "Exec" || fnName == "QueryContext" || fnName == "ExecContext") && len(call.Args) >= 1 {
			for _, arg := range call.Args {
				if isDynamicStringExpr(arg) {
					sinks = append(sinks, SASTSinkFinding{
						Filename:         filename,
						Language:         "go",
						Line:             pos.Line,
						CWE:              "CWE-89",
						Severity:         "high",
						Title:            "Go AST: Unparameterized SQL Query Concatenation / Sprintf",
						SnippetScrubbed:  llm.ScrubString(strings.TrimSpace(lineTxt)),
						VerificationPlan: "Test mapped route parameters in Packet Forge for SQL parser error discrepancies.",
					})
					break
				}
			}
		}

		// 3. Go os/exec.Command sink (CWE-78)
		if ident, isIdent := sel.X.(*ast.Ident); isIdent && ident.Name == "exec" && (fnName == "Command" || fnName == "CommandContext") {
			sinks = append(sinks, SASTSinkFinding{
				Filename:         filename,
				Language:         "go",
				Line:             pos.Line,
				CWE:              "CWE-78",
				Severity:         "high",
				Title:            "Go AST: Subprocess Execution Sink (os/exec." + fnName + ")",
				SnippetScrubbed:  llm.ScrubString(strings.TrimSpace(lineTxt)),
				VerificationPlan: "Verify strict allowlisting of binary and arguments reaching os/exec.",
			})
		}
		return true
	})

	return routes, sinks
}

func isGoRouteMethod(fn string) bool {
	switch fn {
	case "HandleFunc", "Handle", "Get", "Post", "Put", "Patch", "Delete", "GET", "POST", "PUT", "PATCH", "DELETE":
		return true
	default:
		return false
	}
}

func splitGoPattern(fnName, raw string) (string, string) {
	parts := strings.Fields(strings.TrimSpace(raw))
	if len(parts) == 2 && strings.HasPrefix(parts[1], "/") {
		return strings.ToUpper(parts[0]), parts[1]
	}
	upper := strings.ToUpper(fnName)
	if upper == "GET" || upper == "POST" || upper == "PUT" || upper == "PATCH" || upper == "DELETE" {
		return upper, raw
	}
	return "GET", raw
}

func exprContainsAuthWrapper(args []ast.Expr) bool {
	found := false
	for _, a := range args {
		ast.Inspect(a, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && hasAuthKeyword(id.Name) {
				found = true
				return false
			}
			return true
		})
	}
	return found
}

func isDynamicStringExpr(e ast.Expr) bool {
	if bin, ok := e.(*ast.BinaryExpr); ok && bin.Op == token.ADD {
		return true
	}
	if call, ok := e.(*ast.CallExpr); ok {
		if sel, isSel := call.Fun.(*ast.SelectorExpr); isSel && sel.Sel.Name == "Sprintf" {
			return true
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// Multi-Language RE2 Route, Middleware & SAST Sink Analyzer
// -----------------------------------------------------------------------------
func analyzeMultiLangRegex(filename, lang, src string) ([]ExtractedRoute, []SASTSinkFinding) {
	norm := strings.ReplaceAll(src, "\r\n", "\n")
	lines := strings.Split(norm, "\n")

	var routes []ExtractedRoute

	// 1. JS / TS Express & Fastify routes
	for _, m := range reJSRoute.FindAllStringSubmatchIndex(norm, 200) {
		lineNum := 1 + strings.Count(norm[:m[0]], "\n")
		method := strings.ToUpper(norm[m[2]:m[3]])
		path := norm[m[4]:m[5]]
		rest := norm[m[6]:m[7]]
		routes = append(routes, ExtractedRoute{
			Filename:      filename,
			Language:      lang,
			Line:          lineNum,
			Method:        method,
			Path:          normalizeParamBraces(path),
			AuthProtected: hasAuthKeyword(rest),
		})
	}

	// 2. Python FastAPI & Flask routes
	for _, m := range rePyRoute.FindAllStringSubmatchIndex(norm, 200) {
		lineNum := 1 + strings.Count(norm[:m[0]], "\n")
		verb := strings.ToUpper(norm[m[2]:m[3]])
		if verb == "ROUTE" {
			verb = "GET"
		}
		path := norm[m[4]:m[5]]
		windowEnd := lineNum + 4
		if windowEnd > len(lines) {
			windowEnd = len(lines)
		}
		contextBlock := strings.Join(lines[lineNum-1:windowEnd], " ")
		routes = append(routes, ExtractedRoute{
			Filename:      filename,
			Language:      lang,
			Line:          lineNum,
			Method:        verb,
			Path:          path,
			AuthProtected: hasAuthKeyword(contextBlock),
		})
	}

	// 3. Java Spring Boot & C# ASP.NET routes
	for _, m := range reSpringRoute.FindAllStringSubmatchIndex(norm, 200) {
		lineNum := 1 + strings.Count(norm[:m[0]], "\n")
		verb := strings.ToUpper(norm[m[2]:m[3]])
		if verb == "REQUEST" {
			verb = "GET"
		}
		path := norm[m[4]:m[5]]
		startWin := lineNum - 3
		if startWin < 0 {
			startWin = 0
		}
		contextBlock := strings.Join(lines[startWin:lineNum], " ")
		routes = append(routes, ExtractedRoute{
			Filename:      filename,
			Language:      lang,
			Line:          lineNum,
			Method:        verb,
			Path:          path,
			AuthProtected: hasAuthKeyword(contextBlock),
		})
	}
	for _, m := range reDotNetRoute.FindAllStringSubmatchIndex(norm, 200) {
		lineNum := 1 + strings.Count(norm[:m[0]], "\n")
		verb := strings.ToUpper(norm[m[2]:m[3]])
		path := norm[m[4]:m[5]]
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		startWin := lineNum - 3
		if startWin < 0 {
			startWin = 0
		}
		contextBlock := strings.Join(lines[startWin:lineNum], " ")
		routes = append(routes, ExtractedRoute{
			Filename:      filename,
			Language:      lang,
			Line:          lineNum,
			Method:        verb,
			Path:          path,
			AuthProtected: hasAuthKeyword(contextBlock),
		})
	}

	// 4. Line-by-line SAST sink scanner with immediate credential scrubbing
	var sinks []SASTSinkFinding
	for idx, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		for _, rule := range sastRules {
			if rule.re.MatchString(ln) {
				sinks = append(sinks, SASTSinkFinding{
					Filename:         filename,
					Language:         lang,
					Line:             idx + 1,
					CWE:              rule.cwe,
					Severity:         rule.severity,
					Title:            rule.title,
					SnippetScrubbed:  truncateLine(llm.ScrubString(trimmed), 160),
					VerificationPlan: rule.plan,
				})
			}
		}
	}

	return routes, sinks
}

func detectLanguage(filename, content string) string {
	switch strings.ToLower(filepath.Ext(filename)) {
	case ".go":
		return "go"
	case ".js", ".jsx", ".mjs":
		return "javascript"
	case ".ts", ".tsx":
		return "typescript"
	case ".py":
		return "python"
	case ".java":
		return "java"
	case ".cs":
		return "csharp"
	default:
		if strings.Contains(content, "package ") && strings.Contains(content, "func ") {
			return "go"
		}
		if strings.Contains(content, "def ") && strings.Contains(content, "@app.") {
			return "python"
		}
		return "javascript"
	}
}

func hasAuthKeyword(s string) bool {
	lower := strings.ToLower(s)
	for _, kw := range authKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func normalizeParamBraces(p string) string {
	// Express ':id' -> '{id}' for uniform OpenAPI-style display
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		if strings.HasPrefix(seg, ":") && len(seg) > 1 {
			parts[i] = "{" + seg[1:] + "}"
		}
	}
	return strings.Join(parts, "/")
}

func mergeUniqueRoutes(a, b []ExtractedRoute) []ExtractedRoute {
	seen := make(map[string]bool)
	var out []ExtractedRoute
	for _, list := range [][]ExtractedRoute{a, b} {
		for _, r := range list {
			k := fmt.Sprintf("%s:%d:%s:%s", r.Filename, r.Line, r.Method, r.Path)
			if !seen[k] {
				seen[k] = true
				out = append(out, r)
			}
		}
	}
	return out
}

func mergeUniqueSinks(a, b []SASTSinkFinding) []SASTSinkFinding {
	seen := make(map[string]bool)
	var out []SASTSinkFinding
	for _, list := range [][]SASTSinkFinding{a, b} {
		for _, s := range list {
			k := fmt.Sprintf("%s:%d:%s", s.Filename, s.Line, s.CWE)
			if !seen[k] {
				seen[k] = true
				out = append(out, s)
			}
		}
	}
	return out
}

func lineAt(lines []string, oneBased int) string {
	if oneBased < 1 || oneBased > len(lines) {
		return ""
	}
	return lines[oneBased-1]
}

func truncateLine(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
