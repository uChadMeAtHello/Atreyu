package cli

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"atreyu/internal/forge"
	"atreyu/internal/guard"
)

func TestLinuxTargetInferenceAndPowerShellROEConsole(t *testing.T) {
	// 1. Verify Linux CLI target inference for curl & nmap
	toks, err := TokenizeCommand(`curl -sS -H "X-Dojo-Mode: elevated" http://host.docker.internal:3003/api/v2/debug/config`)
	if err != nil {
		t.Fatalf("TokenizeCommand: %v", err)
	}
	if got := InferLinuxTarget(toks[0], toks[1:], ""); got != "http://host.docker.internal:3003/api/v2/debug/config" {
		t.Fatalf("unexpected curl target: %s", got)
	}

	nmapToks, _ := TokenizeCommand(`nmap -sT -Pn -p 3000 host.docker.internal`)
	if got := InferLinuxTarget(nmapToks[0], nmapToks[1:], ""); got != "host.docker.internal:3000" {
		t.Fatalf("unexpected nmap target: %s", got)
	}

	// 2. Verify PowerShell @{...} hashtable header parser
	hdrs := ParsePSHeaders(`@{'X-Dojo-Mode'='elevated'; "Accept"="application/json"}`)
	if hdrs["X-Dojo-Mode"] != "elevated" || hdrs["Accept"] != "application/json" {
		t.Fatalf("unexpected parsed PS headers: %+v", hdrs)
	}

	// 3. Verify Guarded PowerShell Invoke-RestMethod honors ROE & blocks .mil
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"mode":"` + r.Header.Get("X-Dojo-Mode") + `"}`))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	forgeSvc := forge.NewService(nil, nil, nil, nil)
	svc := NewService(nil, nil, nil, nil, forgeSvc)
	rules := []guard.ScopeRule{{RuleEffect: "allow", TargetKind: "host_port", Pattern: u.Host}}

	st, out, _ := svc.evalSinglePSCommand(
		context.Background(),
		"ws-1",
		"op-1",
		`Invoke-RestMethod -Uri '`+srv.URL+`/api/v2/debug/config' -Headers @{'X-Dojo-Mode'='elevated'}`,
		rules,
		nil,
	)
	if st != "executed" || !strings.Contains(out, `"elevated"`) {
		t.Fatalf("expected executed elevated JSON, got status=%s out=%s", st, out)
	}

	stBlocked, _, _ := svc.evalSinglePSCommand(
		context.Background(),
		"ws-1",
		"op-1",
		`Invoke-RestMethod -Uri 'https://portal.defense.mil/api'`,
		rules,
		nil,
	)
	if stBlocked != "denied" {
		t.Fatalf("expected denied on .mil target, got %s", stBlocked)
	}
}
