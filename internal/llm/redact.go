package llm

import (
	"encoding/json"
	"regexp"
	"strings"
)

var (
	// Matches common API keys: sk-*, sk-ant-*, AIza*, AKIA*, ASIA*
	reCommonAPIKeys = regexp.MustCompile(`\b(sk-[A-Za-z0-9_\-]{12,}|AIza[0-9A-Za-z_\-]{20,}|(?:AKIA|ASIA)[0-9A-Z]{12,})\b`)
	// Matches Authorization: Bearer <token>
	reBearerHeader = regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9._\-+/=]{8,}`)
	// Matches JSON key-value credential fields
	reJSONSecretField = regexp.MustCompile(`(?i)("(?:api_key|apikey|x-api-key|authorization|secret_key|access_token)"\s*:\s*")([^"]+)(")`)
)

// ScrubString removes API keys, bearer tokens, and any explicit dynamic secrets
// before writing strings to logs, error messages, or database transcripts.
func ScrubString(input string, dynamicSecrets ...string) string {
	out := input
	for _, sec := range dynamicSecrets {
		trimmed := strings.TrimSpace(sec)
		if len(trimmed) >= 6 {
			out = strings.ReplaceAll(out, trimmed, "[REDACTED_SECRET]")
		}
	}
	out = reBearerHeader.ReplaceAllString(out, "${1}[REDACTED_TOKEN]")
	out = reJSONSecretField.ReplaceAllString(out, "${1}[REDACTED]${3}")
	out = reCommonAPIKeys.ReplaceAllString(out, "[REDACTED_KEY]")
	return out
}

// ScrubJSON marshals v to JSON, scrubs sensitive tokens, and returns valid JSONB bytes.
func ScrubJSON(v any, dynamicSecrets ...string) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		return []byte(`{"redaction_error":"marshal_failed"}`)
	}
	scrubbed := ScrubString(string(raw), dynamicSecrets...)
	if json.Valid([]byte(scrubbed)) {
		return []byte(scrubbed)
	}
	return []byte(`{"redacted":true}`)
}
