// Package enrich performs fail-closed, ROE-scoped passive DNS and HTTP header
// fingerprinting on workspace assets. Out-of-scope assets are never dialed.
package enrich

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"atreyu/internal/graph"
	"atreyu/internal/guard"
	"atreyu/internal/llm"
)

// EnrichResult summarizes passive fingerprinting outcomes across a workspace.
type EnrichResult struct {
	Enriched int `json:"enriched"`
	Skipped  int `json:"skipped_out_of_scope"`
	Failed   int `json:"failed"`
}

// EnrichWorkspaceAssets checks every pending asset in workspaceID against ROE rules
// and performs a bounded HTTP HEAD fingerprint only on explicitly authorized targets.
func EnrichWorkspaceAssets(ctx context.Context, repo graph.Repository, rules []guard.ScopeRule, workspaceID string) (EnrichResult, error) {
	assets, err := repo.ListAssets(ctx, workspaceID, "", "")
	if err != nil {
		return EnrichResult{}, err
	}

	var out EnrichResult
	for _, a := range assets {
		if a.EnrichmentStatus == "enriched" {
			continue
		}
		if a.Port == nil || a.Host == "" {
			out.Skipped++
			continue
		}

		scheme := "http"
		if *a.Port == 443 || *a.Port == 8443 {
			scheme = "https"
		}
		targetURL := fmt.Sprintf("%s://%s:%d/", scheme, a.Host, *a.Port)

		// Fail-closed ROE Gate: NEVER touch an asset unless authorized by workspace ROE!
		allowed, _ := guard.EvaluateTargetScope(targetURL, rules)
		if !allowed {
			out.Skipped++
			continue
		}

		client, err := llm.NewHardenedHTTPClient(targetURL, true, 5*time.Second)
		if err != nil {
			out.Failed++
			continue
		}

		req, _ := http.NewRequestWithContext(ctx, http.MethodHead, targetURL, nil)
		resp, err := client.Do(req)
		if err != nil {
			out.Failed++
			continue
		}
		_ = resp.Body.Close()

		_ = repo.RecordAssetIntelligence(ctx, a.ID, map[string]any{
			"http_status":  resp.StatusCode,
			"server":       resp.Header.Get("Server"),
			"content_type": resp.Header.Get("Content-Type"),
			"enriched_at":  time.Now().UTC().Format(time.RFC3339),
		})
		out.Enriched++
	}
	return out, nil
}
