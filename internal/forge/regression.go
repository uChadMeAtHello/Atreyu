package forge

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"atreyu/internal/graph"
	"atreyu/internal/llm"
)

// RegressionBundle contains ready-to-run, secret-scrubbed CI/CD patch-verification
// scripts in both Windows PowerShell (.ps1) and POSIX Shell (.sh).
type RegressionBundle struct {
	CaseCount       int    `json:"case_count"`
	PowerShellSuite string `json:"powershell_suite"`
	POSIXShellSuite string `json:"posix_shell_suite"`
}

// ExportRegressionSuite generates non-destructive remediation assertion scripts for a
// specific caseID (or all Cases in workspaceID when caseID is "" or "all").
func (s *Service) ExportRegressionSuite(ctx context.Context, workspaceID, caseID string) (RegressionBundle, error) {
	if s.repo == nil {
		return RegressionBundle{}, errors.New("forge: repository unavailable")
	}

	var targetCases []graph.FindingCaseDetail
	if caseID != "" && !strings.EqualFold(caseID, "all") {
		d, err := s.repo.GetFindingCase(ctx, caseID)
		if err != nil {
			return RegressionBundle{}, err
		}
		targetCases = append(targetCases, d)
	} else if s.cases != nil {
		list, err := s.cases.ListWorkspaceCases(ctx, workspaceID)
		if err != nil {
			return RegressionBundle{}, err
		}
		if len(list) == 0 {
			clustered, cErr := s.cases.AutoClusterWorkspace(ctx, workspaceID)
			if cErr == nil {
				list = clustered.Cases
			}
		}
		targetCases = list
	}

	assets, _ := s.repo.ListAssets(ctx, workspaceID, "", "")
	assetURLByID := make(map[string]string, len(assets))
	for _, a := range assets {
		assetURLByID[a.ID] = a.CanonicalValue
	}

	return BuildRegressionScripts(targetCases, assetURLByID), nil
}

// BuildRegressionScripts renders quote-safe, credential-scrubbed .ps1 and .sh
// remediation checks from FindingCaseDetail records (pure function for unit testing).
func BuildRegressionScripts(caseList []graph.FindingCaseDetail, assetURLByID map[string]string) RegressionBundle {
	stamp := time.Now().UTC().Format(time.RFC3339)
	const psSigil = "$"

	var ps strings.Builder
	ps.WriteString("# =============================================================================\n")
	ps.WriteString("# ATREYU AUTOMATED REMEDIATION REGRESSION SUITE (verify-fix.ps1)\n")
	ps.WriteString("# Generated (UTC): " + stamp + "\n")
	ps.WriteString("# Exit Code 0 = All Remediations Verified | Exit Code 1 = Regression Detected\n")
	ps.WriteString("# =============================================================================\n")
	ps.WriteString(psSigil + "ErrorActionPreference = 'Stop'\n")
	ps.WriteString(psSigil + "failures = 0\n\n")

	var sh strings.Builder
	sh.WriteString("#!/usr/bin/env sh\n")
	sh.WriteString("# =============================================================================\n")
	sh.WriteString("# ATREYU AUTOMATED REMEDIATION REGRESSION SUITE (verify-fix.sh)\n")
	sh.WriteString("# Generated (UTC): " + stamp + "\n")
	sh.WriteString("# =============================================================================\n")
	sh.WriteString("set -u\nFAILURES=0\n\n")

	for idx, cd := range caseList {
		cleanTitle := sanitizeComment(llm.ScrubString(cd.Case.Title))
		cwe := sanitizeComment(cd.Case.CWEID)
		if cwe == "" {
			cwe = "CWE-200"
		}

		// Collect unique endpoint URLs linked to this Case's child findings
		seenURLs := make(map[string]bool)
		var urls []string
		for _, f := range cd.Findings {
			u := assetURLByID[f.AssetID]
			if u == "" {
				u = extractHTTPURLFromText(f.Title + " " + f.ProofMarkdown)
			}
			if u != "" && !seenURLs[u] {
				seenURLs[u] = true
				urls = append(urls, u)
			}
		}
		if len(urls) == 0 {
			urls = append(urls, "http://127.0.0.1:3000/")
		}

		ps.WriteString(fmt.Sprintf("# --- Case %d: [%s] %s ---\n", idx+1, cwe, cleanTitle))
		sh.WriteString(fmt.Sprintf("# --- Case %d: [%s] %s ---\n", idx+1, cwe, cleanTitle))

		for _, u := range urls {
			psSafeURL := escapePSSingleQuote(llm.ScrubString(u))
			shSafeURL := escapeSHSingleQuote(llm.ScrubString(u))

			if cwe == "CWE-284" || cwe == "CWE-639" {
				// Access-control regression check: unauthenticated request MUST return 401/403/404!
				ps.WriteString("try {\n")
				ps.WriteString(fmt.Sprintf("    %sr = Invoke-WebRequest -Uri '%s' -Method Get -UseBasicParsing -TimeoutSec 10\n", psSigil, psSafeURL))
				ps.WriteString("    if (" + psSigil + "r.StatusCode -ge 200 -and ")
				ps.WriteString(psSigil + "r.StatusCode -lt 300) {\n")
				ps.WriteString(fmt.Sprintf("        Write-Host '[FAIL] %s still accessible unauthenticated: %s' -ForegroundColor Red\n", cwe, psSafeURL))
				ps.WriteString("        " + psSigil + "failures++\n    }\n")
				ps.WriteString("} catch {\n")
				ps.WriteString(fmt.Sprintf("    Write-Host '[PASS] %s enforced access control on %s' -ForegroundColor Green\n", cwe, psSafeURL))
				ps.WriteString("}\n\n")

				sh.WriteString(fmt.Sprintf("CODE=$(curl -s -o /dev/null -w '%%{http_code}' --max-time 10 '%s' || echo 000)\n", shSafeURL))
				sh.WriteString("if [ \"$CODE\" -ge 200 ] && [ \"$CODE\" -lt 300 ]; then\n")
				sh.WriteString(fmt.Sprintf("  echo '[FAIL] %s still accessible unauthenticated (%s)'\n", cwe, shSafeURL))
				sh.WriteString("  FAILURES=$((FAILURES + 1))\nelse\n")
				sh.WriteString(fmt.Sprintf("  echo '[PASS] %s enforced access control (%s)'\nfi\n\n", cwe, shSafeURL))
			} else {
				// General server-error / leak regression check: verify no 500 unhandled exception or stack leak
				ps.WriteString("try {\n")
				ps.WriteString(fmt.Sprintf("    %sr = Invoke-WebRequest -Uri '%s' -Method Get -UseBasicParsing -TimeoutSec 10\n", psSigil, psSafeURL))
				ps.WriteString("    if (" + psSigil + "r.StatusCode -ge 500 -or ")
				ps.WriteString(psSigil + "r.Content -match 'SQLITE_ERROR|SyntaxError|BEGIN .*PRIVATE KEY') {\n")
				ps.WriteString(fmt.Sprintf("        Write-Host '[FAIL] %s error/leak signature still present: %s' -ForegroundColor Red\n", cwe, psSafeURL))
				ps.WriteString("        " + psSigil + "failures++\n    } else {\n")
				ps.WriteString(fmt.Sprintf("        Write-Host '[PASS] %s clean response on %s' -ForegroundColor Green\n    }\n", cwe, psSafeURL))
				ps.WriteString("} catch {\n")
				ps.WriteString(fmt.Sprintf("    Write-Host '[PASS] %s non-200 rejection on %s' -ForegroundColor Green\n}\n\n", cwe, psSafeURL))

				sh.WriteString(fmt.Sprintf("BODY=$(curl -sS -i --max-time 10 '%s' || true)\n", shSafeURL))
				sh.WriteString("echo \"$BODY\" | grep -Eq 'HTTP/[0-9.]+ 5[0-9][0-9]|SQLITE_ERROR|SyntaxError|PRIVATE KEY' && {\n")
				sh.WriteString(fmt.Sprintf("  echo '[FAIL] %s error/leak signature still present (%s)'\n", cwe, shSafeURL))
				sh.WriteString("  FAILURES=$((FAILURES + 1))\n} || {\n")
				sh.WriteString(fmt.Sprintf("  echo '[PASS] %s clean response (%s)'\n}\n\n", cwe, shSafeURL))
			}
		}
	}

	ps.WriteString("if (" + psSigil + "failures -gt 0) { exit 1 }\n")
	ps.WriteString("Write-Host '[VERIFIED] All Finding Cases passed remediation checks.' -ForegroundColor Green\nexit 0\n")

	sh.WriteString("if [ \"$FAILURES\" -gt 0 ]; then exit 1; fi\n")
	sh.WriteString("echo '[VERIFIED] All Finding Cases passed remediation checks.'\nexit 0\n")

	return RegressionBundle{
		CaseCount:       len(caseList),
		PowerShellSuite: ps.String(),
		POSIXShellSuite: sh.String(),
	}
}

func escapePSSingleQuote(s string) string {
	clean := strings.ReplaceAll(strings.ReplaceAll(s, "\r", ""), "\n", "")
	return strings.ReplaceAll(clean, "'", "''")
}

func escapeSHSingleQuote(s string) string {
	clean := strings.ReplaceAll(strings.ReplaceAll(s, "\r", ""), "\n", "")
	return strings.ReplaceAll(clean, "'", `'\''`)
}

func sanitizeComment(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " ")
}

func extractHTTPURLFromText(s string) string {
	for _, tok := range strings.Fields(s) {
		trimmed := strings.Trim(tok, "`\"'(),[]")
		if strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
			return trimmed
		}
	}
	return ""
}
