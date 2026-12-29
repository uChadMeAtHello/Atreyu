package whitebox

import (
	"context"
	"strings"
	"testing"

	"atreyu/internal/graph"
	"atreyu/internal/guard"
)

func TestHybridGoASTAndExpressSourceToSurfaceFusion(t *testing.T) {
	goCode := `package api
import (
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"
)
func Register(mux *http.ServeMux, db *sql.DB) {
	mux.HandleFunc("GET /api/v1/public-export", func(w http.ResponseWriter, r *http.Request) {
		q := fmt.Sprintf("SELECT * FROM exports WHERE id = '%s'", r.URL.Query().Get("id"))
		_, _ = db.Query(q)
		_ = exec.Command("sh", "-c", "ls")
	})
	mux.HandleFunc("POST /api/v1/admin/seal", RequireRole("admin", nil))
}`

	expressCode := `
const SECRET = "sk-1234567890abcdefghijklmnop";
app.get('/api/v2/invoices/:id', (req, res) => {
  db.query("SELECT * FROM invoices WHERE id = " + req.params.id);
});
app.post('/api/v2/users', requireAuthJWT, createUser);
`

	repo := graph.NewMemoryRepo()
	svc := NewService(nil, repo)

	// Authorize ONLY host.docker.internal:3000 in ROE
	rules := []guard.ScopeRule{
		{RuleEffect: "allow", TargetKind: "host_port", Pattern: "host.docker.internal:3000"},
	}

	rep, err := svc.AnalyzeAndFuse(context.Background(), rules, AnalyzeRequest{
		WorkspaceID: "ws-default",
		BaseOrigin:  "http://host.docker.internal:3000",
		Files: []SourceFile{
			{Filename: "handlers.go", Content: goCode},
			{Filename: "routes.js", Content: expressCode},
		},
	})
	if err != nil {
		t.Fatalf("AnalyzeAndFuse failed: %v", err)
	}

	// 1. Verify 4 total routes extracted (2 Go AST + 2 Express), 2 unprotected gaps, and 4 ROE-fused assets!
	if len(rep.Routes) != 4 || rep.UnprotectedRoutes != 2 || rep.FusedAssetCount != 4 {
		t.Fatalf("unexpected route/fusion counts: routes=%d unprotected=%d fused=%d", len(rep.Routes), rep.UnprotectedRoutes, rep.FusedAssetCount)
	}

	// 2. Verify CWE-89, CWE-78, and CWE-798 sinks detected & raw API secret scrubbed!
	if len(rep.Sinks) < 3 {
		t.Fatalf("expected >=3 SAST sinks across Go AST + Express, got %+v", rep.Sinks)
	}
	for _, sk := range rep.Sinks {
		if strings.Contains(sk.SnippetScrubbed, "sk-1234567890") {
			t.Fatal("SECURITY FAILURE: SAST snippet leaked unredacted API key!")
		}
	}

	// 3. Verify out-of-scope BaseOrigin (.mil) fuses ZERO assets into Attack Surface!
	blockedRep, err := svc.AnalyzeAndFuse(context.Background(), rules, AnalyzeRequest{
		WorkspaceID: "ws-default",
		BaseOrigin:  "https://portal.defense.mil",
		Files:       []SourceFile{{Filename: "routes.js", Content: expressCode}},
	})
	if err != nil {
		t.Fatalf("AnalyzeAndFuse blocked check: %v", err)
	}
	if blockedRep.FusedAssetCount != 0 || blockedRep.SkippedOutOfScope != 2 {
		t.Fatalf("expected 0 fused assets & 2 ROE-skipped routes on .mil, got %+v", blockedRep)
	}
}
