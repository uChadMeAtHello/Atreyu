package llm

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const maxVisionImageBytes = 4 * 1024 * 1024 // 4 MiB decoded image limit

var allowedVisionMIMEs = map[string]bool{
	"image/png":  true,
	"image/jpeg": true,
	"image/webp": true,
	"image/gif":  true,
}

// IsOpenAIReasoningModel reports whether modelID belongs to an OpenAI reasoning
// model family (o1, o3, o4, gpt-5) that accepts reasoning_effort parameters.
func IsOpenAIReasoningModel(modelID string) bool {
	m := strings.ToLower(strings.TrimSpace(modelID))
	return strings.HasPrefix(m, "o1") ||
		strings.HasPrefix(m, "o3") ||
		strings.HasPrefix(m, "o4") ||
		strings.HasPrefix(m, "gpt-5")
}

// ResolveReasoningEffort selects an explicit or role-optimal reasoning depth.
func ResolveReasoningEffort(explicitEffort, agentRole string) string {
	switch strings.ToLower(strings.TrimSpace(explicitEffort)) {
	case "low", "medium", "high":
		return strings.ToLower(strings.TrimSpace(explicitEffort))
	}
	switch strings.ToLower(strings.TrimSpace(agentRole)) {
	case "judge", "hypothesis", "chain_synthesizer":
		return "high"
	case "planner", "goals", "mainagent", "retester":
		return "medium"
	default: // worker, probe, mainagent_btw
		return "low"
	}
}

// ValidateImageDataURI enforces local base64 data:image/* URIs and blocks remote
// http(s):// URLs so attackers cannot trigger third-party SSRF fetches via Vision.
func ValidateImageDataURI(uri string) (string, error) {
	trimmed := strings.TrimSpace(uri)
	if !strings.HasPrefix(trimmed, "data:image/") {
		return "", errors.New("vision: image_data_uri must be a local base64 data:image/(png|jpeg|webp|gif) URI (remote URLs forbidden)")
	}
	parts := strings.SplitN(trimmed, ",", 2)
	if len(parts) != 2 || !strings.HasSuffix(parts[0], ";base64") {
		return "", errors.New("vision: malformed base64 data URI header")
	}
	mime := strings.TrimPrefix(strings.TrimSuffix(parts[0], ";base64"), "data:")
	if !allowedVisionMIMEs[mime] {
		return "", fmt.Errorf("vision: unsupported image MIME %q", mime)
	}
	decoded, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return "", errors.New("vision: invalid base64 image payload")
	}
	if len(decoded) == 0 || len(decoded) > maxVisionImageBytes {
		return "", fmt.Errorf("vision: decoded image size (%d bytes) exceeds 4 MiB limit", len(decoded))
	}
	return mime, nil
}

// ValidateStrictSchema ensures a ResponseJSONSchema has a valid identifier and JSON body.
func ValidateStrictSchema(s *ResponseJSONSchema) error {
	if s == nil {
		return nil
	}
	if strings.TrimSpace(s.Name) == "" {
		return errors.New("llm_schema: schema name is required")
	}
	if len(s.Schema) == 0 || !json.Valid(s.Schema) {
		return errors.New("llm_schema: invalid JSON schema definition")
	}
	return nil
}

// OptimizeMessagesForCacheAndContext places all system instructions deterministically
// at index 0 (maximizing OpenAI Automatic Prompt Caching prefix hits) and compacts
// older middle messages if non-system turns exceed maxNonSystemTurns.
func OptimizeMessagesForCacheAndContext(msgs []Message, maxNonSystemTurns int) []Message {
	if len(msgs) == 0 {
		return nil
	}
	var sys []Message
	var conv []Message
	for _, m := range msgs {
		if m.Role == RoleSystem {
			sys = append(sys, m)
		} else {
			conv = append(conv, m)
		}
	}

	if maxNonSystemTurns <= 6 {
		maxNonSystemTurns = 24
	}
	if len(conv) <= maxNonSystemTurns {
		out := make([]Message, 0, len(sys)+len(conv))
		out = append(out, sys...)
		out = append(out, conv...)
		return out
	}

	// Keep initial mission prompt (conv[0]) + compact middle episodic history + keep tail turns
	keepTail := maxNonSystemTurns - 2
	splitIdx := len(conv) - keepTail
	// Never split right before a RoleTool message whose assistant tool_call precedes it!
	for splitIdx > 1 && conv[splitIdx].Role == RoleTool {
		splitIdx--
	}

	var summaryBuf strings.Builder
	summaryBuf.WriteString("[EPISODIC CONTEXT COMPACTION SUMMARY]: ")
	for _, old := range conv[1:splitIdx] {
		snippet := strings.TrimSpace(old.Content)
		if len(snippet) > 140 {
			snippet = snippet[:140] + "..."
		}
		if snippet != "" {
			summaryBuf.WriteString(fmt.Sprintf("[%s: %s] ", old.Role, snippet))
		}
	}

	out := make([]Message, 0, len(sys)+2+(len(conv)-splitIdx))
	out = append(out, sys...)
	out = append(out, conv[0])
	out = append(out, Message{Role: RoleUser, Content: summaryBuf.String()})
	out = append(out, conv[splitIdx:]...)
	return out
}
