package llm

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFrontierOpenAIResponsesReasoningStrictSchemaAndVisionGuard(t *testing.T) {
	// 1. Remote http:// Vision URL MUST be rejected (SSRF protection!)
	if _, err := ValidateImageDataURI("https://evil.example/diagram.png"); err == nil {
		t.Fatal("expected remote http(s) image URL to be rejected by Vision guard")
	}

	// Valid 1x1 PNG base64
	onePxPNG := "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A})
	if mime, err := ValidateImageDataURI(onePxPNG); err != nil || mime != "image/png" {
		t.Fatalf("expected valid image/png, got mime=%s err=%v", mime, err)
	}

	// 2. Verify role-based reasoning effort escalation
	if got := ResolveReasoningEffort("", "chain_synthesizer"); got != "high" {
		t.Fatalf("expected high effort for chain_synthesizer, got %s", got)
	}
	if got := ResolveReasoningEffort("", "worker"); got != "low" {
		t.Fatalf("expected low effort for worker, got %s", got)
	}

	// 3. Verify OpenAI /v1/responses wire format sends reasoning.effort + strict json_schema + input_image
	var wireBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &wireBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"output":[{"type":"message","content":[{"type":"output_text","text":"{\"routes\":[\"/api/v2/vault\"]}"}]}],"usage":{"input_tokens":120,"output_tokens":30,"total_tokens":150,"input_tokens_details":{"cached_tokens":96},"output_tokens_details":{"reasoning_tokens":18}}}`))
	}))
	defer srv.Close()

	client, err := NewHardenedHTTPClient(srv.URL+"/v1/responses", true, 5*time.Second)
	if err != nil {
		t.Fatalf("NewHardenedHTTPClient: %v", err)
	}

	prof := ProfileConfig{
		ID:                   "oai-frontier",
		Name:                 "OpenAI o3 Responses",
		Provider:             ProviderOpenAI,
		ModelID:              "o3-mini",
		BaseURL:              srv.URL + "/v1/responses",
		AllowPinnedLocalHost: true,
	}

	resp, err := Dispatch(context.Background(), client, prof, CompletionRequest{
		AgentRole: "chain_synthesizer",
		Messages: []Message{
			{Role: RoleUser, Content: "Extract API routes", ImageDataURI: onePxPNG},
			{Role: RoleSystem, Content: "System instruction hoisted to index 0"},
		},
		ResponseSchema: &ResponseJSONSchema{
			Name:   "surface_extract",
			Strict: true,
			Schema: json.RawMessage(`{"type":"object","properties":{"routes":{"type":"array","items":{"type":"string"}}},"required":["routes"],"additionalProperties":false}`),
		},
	})
	if err != nil {
		t.Fatalf("Dispatch failed: %v", err)
	}
	if resp.Usage.CachedTokens != 96 || resp.Usage.ReasoningTokens != 18 || resp.ReasoningEffort != "high" {
		t.Fatalf("unexpected usage/effort telemetry: %+v", resp)
	}

	// Verify system message was hoisted to index 0 for Prompt Caching
	inputs, _ := wireBody["input"].([]any)
	firstMsg, _ := inputs[0].(map[string]any)
	if firstMsg["role"] != "system" {
		t.Fatalf("expected system message hoisted to index 0, got %+v", firstMsg)
	}
	reasoningMap, _ := wireBody["reasoning"].(map[string]any)
	if reasoningMap["effort"] != "high" {
		t.Fatalf("expected wire reasoning.effort=high, got %+v", reasoningMap)
	}

	// 4. Verify Context Compaction shrinks >10 turns cleanly
	var many []Message
	many = append(many, Message{Role: RoleSystem, Content: "SYS"})
	for i := 0; i < 16; i++ {
		many = append(many, Message{Role: RoleUser, Content: "Turn content"})
	}
	compacted := OptimizeMessagesForCacheAndContext(many, 8)
	if len(compacted) >= len(many) || !strings.Contains(compacted[2].Content, "EPISODIC CONTEXT COMPACTION") {
		t.Fatalf("expected context compaction summary at index 2, got len=%d", len(compacted))
	}
}
