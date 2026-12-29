package recon

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestJSBundleUnpackerOpenAPIAndPassiveTokenAuditor(t *testing.T) {
	// Craft an unsigned "alg":"none" JWT without expiration
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin","role":"superuser"}`))
	unsignedJWT := hdr + "." + pay + "."

	jsBundleResp := "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n" +
		`const API_USERS = "/api/v2/internal/users";` + "\n" +
		`const GQL = '/graphql';` + "\n" +
		`const LEAKED_AWS = "AKIAIOSFODNN7EXAMPLE";`

	res := AnalyzeExchange(ExchangeInput{
		Scheme:      "http",
		Host:        "host.docker.internal",
		Port:        3000,
		Path:        "/assets/app.bundle.js",
		RawResponse: []byte(jsBundleResp),
		SensitiveHeaders: map[string]string{
			"req.authorization": "Bearer " + unsignedJWT,
			"resp.set-cookie":   "PHPSESSID=xyz987; Path=/",
		},
	})

	// 1. Verify hidden SPA routes unpacked cleanly
	if len(res.Endpoints) != 2 {
		t.Fatalf("expected 2 unpacked endpoints, got %+v", res.Endpoints)
	}
	if res.Endpoints[0].CanonicalURL != "http://host.docker.internal:3000/api/v2/internal/users" {
		t.Fatalf("unexpected unpacked endpoint: %+v", res.Endpoints[0])
	}

	// 2. Verify alg:none JWT, missing exp, insecure cookie, and AWS key leak detected
	var cwes []string
	for _, f := range res.Findings {
		cwes = append(cwes, f.CWE)
		// Raw AWS secret MUST be masked in proof!
		if strings.Contains(f.ProofMarkdown, "AKIAIOSFODNN7EXAMPLE") {
			t.Fatal("SECURITY FAILURE: passive auditor leaked full unmasked AWS key into proof!")
		}
	}
	joinedCWEs := strings.Join(cwes, ",")
	for _, expectedCWE := range []string{"CWE-347", "CWE-613", "CWE-1004", "CWE-798"} {
		if !strings.Contains(joinedCWEs, expectedCWE) {
			t.Fatalf("expected CWE %s in findings, got %s", expectedCWE, joinedCWEs)
		}
	}

	// 3. Verify OpenAPI v3 path unpacking
	openAPIResp := "HTTP/1.1 200 OK\r\n\r\n" + `{"openapi":"3.0.1","paths":{"/users/v1/_debug":{}," /books/v1/{book}":{}}}`
	oaRes := AnalyzeExchange(ExchangeInput{
		Scheme:      "http",
		Host:        "host.docker.internal",
		Port:        3001,
		Path:        "/openapi.json",
		RawResponse: []byte(openAPIResp),
	})
	if len(oaRes.Endpoints) < 1 || len(oaRes.Endpoints) != 2 || !strings.Contains(oaRes.Endpoints[1].CanonicalURL, "/users/v1/_debug") {
		t.Fatalf("expected OpenAPI path /users/v1/_debug, got %+v", oaRes.Endpoints)
	}
}
